/*
 * sc_net.c — portable socket helpers.
 *
 * The select()-driven send/recv loops mirror AbstractProxy.SendData /
 * RecvData from the original proxy32 engine, minus the Win32 cancel-event
 * (callers that need cancellation use short timeouts and their own flag).
 */
#if !defined(_WIN32)
#  define _POSIX_C_SOURCE 200112L   /* getaddrinfo, fcntl, select */
#endif
#include "sc_net.h"
#include "sc_log.h"

#include <string.h>
#include <stdio.h>
#include <time.h>

#if defined(_WIN32)
#  include <ws2tcpip.h>
#  define SC_LASTERR()    WSAGetLastError()
#  define SC_EWOULDBLOCK  WSAEWOULDBLOCK
#  define SC_EINPROGRESS  WSAEWOULDBLOCK
   typedef int sc_socklen_t;
#else
#  include <unistd.h>
#  include <errno.h>
#  include <fcntl.h>
#  include <sys/select.h>
#  define SC_LASTERR()    (errno)
#  define SC_EWOULDBLOCK  EWOULDBLOCK
#  define SC_EINPROGRESS  EINPROGRESS
   typedef socklen_t sc_socklen_t;
#endif

int sc_net_init(void)
{
#if defined(_WIN32)
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? 0 : -1;
#else
    return 0;
#endif
}

void sc_net_cleanup(void)
{
#if defined(_WIN32)
    WSACleanup();
#endif
}

void sc_net_close(sc_socket_t s)
{
    if (s == SC_INVALID_SOCKET)
        return;
#if defined(_WIN32)
    closesocket(s);
#else
    close(s);
#endif
}

static int set_nonblocking(sc_socket_t s, int nonblock)
{
#if defined(_WIN32)
    u_long mode = nonblock ? 1u : 0u;
    return ioctlsocket(s, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (nonblock)
        flags |= O_NONBLOCK;
    else
        flags &= ~O_NONBLOCK;
    return fcntl(s, F_SETFL, flags);
#endif
}

int sc_parse_ipv4(const char *s, uint32_t *out_addr)
{
    struct in_addr a;
    if (!s || !out_addr)
        return -1;
    if (inet_pton(AF_INET, s, &a) != 1)
        return -1;
    *out_addr = a.s_addr;
    return 0;
}

int sc_resolve_ipv4(const char *host, uint32_t *out_addr)
{
    struct addrinfo hints, *res = NULL;

    if (!host || !out_addr)
        return -1;

    /* Fast path for dotted-quad literals. */
    if (sc_parse_ipv4(host, out_addr) == 0)
        return 0;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, NULL, &hints, &res) != 0 || res == NULL) {
        sc_log(SC_LOG_WARN, "sc_resolve_ipv4: cannot resolve '%s'", host);
        return -1;
    }

    *out_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
    freeaddrinfo(res);
    return 0;
}

int sc_tcp_connect_fd(sc_socket_t s, uint32_t addr_net, uint16_t port_host,
                      int timeout_ms)
{
    struct sockaddr_in sa;
    fd_set wfd, efd;
    struct timeval tv;
    int rc, err;
    sc_socklen_t errlen;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_port        = htons(port_host);
    sa.sin_addr.s_addr = addr_net;

    if (set_nonblocking(s, 1) != 0)
        return -1;

    rc = connect(s, (struct sockaddr *)&sa, sizeof(sa));
    if (rc == 0)
        goto connected; /* immediate success (rare) */

    if (SC_LASTERR() != SC_EINPROGRESS
#if !defined(_WIN32)
        && SC_LASTERR() != EINPROGRESS
#endif
       )
        return -1;

    FD_ZERO(&wfd);
    FD_ZERO(&efd);
    FD_SET(s, &wfd);
    FD_SET(s, &efd);
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    rc = select((int)(s + 1), NULL, &wfd, &efd, &tv);
    if (rc <= 0 || FD_ISSET(s, &efd))
        return -1;

    /* Confirm there was no asynchronous connect error. */
    err = 0;
    errlen = (sc_socklen_t)sizeof(err);
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &errlen) != 0 || err != 0)
        return -1;

connected:
    set_nonblocking(s, 0); /* back to blocking for the simple IO helpers */
    return 0;
}

sc_socket_t sc_tcp_connect(uint32_t addr_net, uint16_t port_host,
                           int timeout_ms)
{
    sc_socket_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == SC_INVALID_SOCKET)
        return SC_INVALID_SOCKET;

    if (sc_tcp_connect_fd(s, addr_net, port_host, timeout_ms) != 0) {
        sc_net_close(s);
        return SC_INVALID_SOCKET;
    }
    return s;
}

int sc_send_all(sc_socket_t s, const void *buf, size_t len, int timeout_ms)
{
    const char *p = (const char *)buf;
    size_t sent = 0;

    if (s == SC_INVALID_SOCKET)
        return -1;

    while (sent < len) {
        fd_set wfd;
        struct timeval tv;
        int rc, n;

        FD_ZERO(&wfd);
        FD_SET(s, &wfd);
        tv.tv_sec  = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;

        rc = select((int)(s + 1), NULL, &wfd, NULL, &tv);
        if (rc <= 0) {
            sc_log(SC_LOG_SOCKS, "sc_send_all: select rc=%d err=%d", rc, SC_LASTERR());
            return -1;
        }

        n = send(s, p + sent, (int)(len - sent), 0);
        if (n <= 0) {
            if (n < 0 && SC_LASTERR() == SC_EWOULDBLOCK)
                continue;
            sc_log(SC_LOG_SOCKS, "sc_send_all: send err=%d", SC_LASTERR());
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

int sc_recv_some(sc_socket_t s, void *buf, size_t len, int timeout_ms)
{
    fd_set rfd, efd;
    struct timeval tv;
    int rc, n;

    if (s == SC_INVALID_SOCKET)
        return -1;

    FD_ZERO(&rfd);
    FD_ZERO(&efd);
    FD_SET(s, &rfd);
    FD_SET(s, &efd);
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    rc = select((int)(s + 1), &rfd, NULL, &efd, &tv);
    if (rc <= 0 || FD_ISSET(s, &efd))
        return (rc == 0) ? 0 /* timeout -> treat as no data */ : -1;

    n = recv(s, (char *)buf, (int)len, 0);
    if (n < 0 && SC_LASTERR() == SC_EWOULDBLOCK)
        return 0;
    return n;
}

int sc_recv_all(sc_socket_t s, void *buf, size_t len, int timeout_ms)
{
    char *p = (char *)buf;
    size_t got = 0;
    int idle = 0;

    while (got < len) {
        int n = sc_recv_some(s, p + got, len - got, 1000);
        if (n < 0)
            return -1;
        if (n == 0) {
            /* no data this slice; honour overall timeout in ~1s steps */
            idle += 1000;
            if (idle >= timeout_ms)
                return -1;
            continue;
        }
        idle = 0;
        got += (size_t)n;
    }
    return (int)got;
}

uint64_t sc_now_ms(void)
{
#if defined(_WIN32)
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
#endif
}

const char *sc_ip_str(uint32_t addr_net, char *buf, size_t buflen)
{
    unsigned char *b = (unsigned char *)&addr_net;
    snprintf(buf, buflen, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    return buf;
}

int sc_is_lan_addr(uint32_t addr_net)
{
    uint32_t h = ntohl(addr_net);
    unsigned a = (h >> 24) & 0xFF;
    unsigned b = (h >> 16) & 0xFF;

    if (a == 127) return 1;                 /* 127.0.0.0/8  loopback */
    if (a == 10)  return 1;                 /* 10.0.0.0/8            */
    if (a == 192 && b == 168) return 1;     /* 192.168.0.0/16       */
    if (a == 172 && b >= 16 && b <= 31) return 1; /* 172.16.0.0/12  */
    if (a == 169 && b == 254) return 1;     /* 169.254.0.0/16 APIPA */
    return 0;
}
