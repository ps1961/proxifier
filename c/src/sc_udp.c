/*
 * sc_udp.c — SOCKS5 UDP ASSOCIATE session over the proxy chain.
 */
#if !defined(_WIN32)
#  define _POSIX_C_SOURCE 200112L
#endif
#include "sc_udp.h"
#include "sc_log.h"

#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#  include <sys/select.h>
#  include <errno.h>
   typedef socklen_t sc_socklen_t;
#else
   typedef int sc_socklen_t;
#endif

/* ----------------------------------------------------------------- framing */

size_t sc_udp_pack(const char *host, uint16_t port, const void *data,
                   size_t len, unsigned char *out, size_t cap)
{
    size_t i = 0;
    uint32_t ip;
    uint16_t pn = htons(port);

    if (!host || !out)
        return 0;

    if (cap < 4)
        return 0;
    out[i++] = 0; out[i++] = 0;      /* RSV */
    out[i++] = 0;                    /* FRAG: standalone datagram */

    if (sc_parse_ipv4(host, &ip) == 0) {
        if (cap < i + 1 + 4 + 2 + len)
            return 0;
        out[i++] = 0x01;
        memcpy(out + i, &ip, 4); i += 4;
    } else {
        size_t hlen = strlen(host);
        if (hlen == 0 || hlen > 255 || cap < i + 2 + hlen + 2 + len)
            return 0;
        out[i++] = 0x03;
        out[i++] = (unsigned char)hlen;
        memcpy(out + i, host, hlen); i += hlen;
    }
    memcpy(out + i, &pn, 2); i += 2;
    if (len)
        memcpy(out + i, data, len);
    return i + len;
}

int sc_udp_unpack(const unsigned char *pkt, size_t len, sc_endpoint *from,
                  size_t *data_off)
{
    size_t i;
    uint16_t pn;

    if (!pkt || len < 4)
        return -1;
    if (pkt[2] != 0)
        return -2;                   /* fragment: not supported */

    switch (pkt[3]) {
    case 0x01:
        if (len < 4 + 4 + 2) return -1;
        if (from) {
            uint32_t ip;
            memcpy(&ip, pkt + 4, 4);
            sc_ip_str(ip, from->host, sizeof(from->host));
        }
        i = 8;
        break;
    case 0x03: {
        size_t n;
        if (len < 5) return -1;
        n = pkt[4];
        if (len < 5 + n + 2) return -1;
        if (from) { memcpy(from->host, pkt + 5, n); from->host[n] = '\0'; }
        i = 5 + n;
        break;
    }
    case 0x04:
        if (len < 4 + 16 + 2) return -1;
        if (from) inet_ntop(AF_INET6, pkt + 4, from->host, sizeof(from->host));
        i = 20;
        break;
    default:
        return -1;
    }

    memcpy(&pn, pkt + i, 2);
    if (from) from->port = ntohs(pn);
    if (data_off) *data_off = i + 2;
    return 0;
}

/* ----------------------------------------------------------------- session */

static int is_unspecified(const char *host)
{
    return host[0] == '\0' || strcmp(host, "0.0.0.0") == 0;
}

int sc_udp_attach(const sc_chain *chain, sc_socket_t udp_sock, int udp_hack,
                  sc_udp *u, int timeout_ms)
{
    const sc_proxy_item *last = NULL;
    sc_socket_t ctrl;
    sc_endpoint relay;
    char client_host[SC_MAX_HOST] = "0.0.0.0";
    uint16_t client_port = 0;

    if (!chain || !u || udp_sock == SC_INVALID_SOCKET)
        return -1;
    memset(u, 0, sizeof(*u));
    u->ctrl = SC_INVALID_SOCKET;
    u->udp  = udp_sock;

    ctrl = socket(AF_INET, SOCK_STREAM, 0);
    if (ctrl == SC_INVALID_SOCKET)
        return -1;

    if (sc_chain_reach_last_socks5(chain, ctrl, timeout_ms, &last) != 0)
        goto fail;

    if (!udp_hack) {
        /* Tell the proxy which address we will send from: the local IP we use
         * towards it, and the UDP socket's port (binding it if need be). */
        struct sockaddr_in ua, ca;
        sc_socklen_t l = (sc_socklen_t)sizeof(ua);

        memset(&ua, 0, sizeof(ua));
        if (getsockname(udp_sock, (struct sockaddr *)&ua, &l) != 0 ||
            ua.sin_port == 0) {
            memset(&ua, 0, sizeof(ua));
            ua.sin_family = AF_INET;
            ua.sin_addr.s_addr = htonl(INADDR_ANY);
            if (bind(udp_sock, (struct sockaddr *)&ua, sizeof(ua)) != 0)
                goto fail;
            l = (sc_socklen_t)sizeof(ua);
            if (getsockname(udp_sock, (struct sockaddr *)&ua, &l) != 0)
                goto fail;
        }
        client_port = ntohs(ua.sin_port);

        memset(&ca, 0, sizeof(ca));
        l = (sc_socklen_t)sizeof(ca);
        if (getsockname(ctrl, (struct sockaddr *)&ca, &l) == 0)
            sc_ip_str(ca.sin_addr.s_addr, client_host, sizeof(client_host));
    }

    if (sc_socks5_udp_associate(ctrl, last, client_host, client_port, &relay,
                                timeout_ms) != 0)
        goto fail;

    /* Relay "0.0.0.0" means: the server we are talking to. */
    if (sc_resolve_ipv4(is_unspecified(relay.host) ? last->server : relay.host,
                        &u->relay_addr_net) != 0) {
        sc_log(SC_LOG_WARN, "UDP: cannot resolve relay address '%s'", relay.host);
        goto fail;
    }
    u->relay_port_host = relay.port;
    u->ctrl = ctrl;

    sc_log(SC_LOG_SOCKS, "UDP association ready (relay port %u)", relay.port);
    return 0;

fail:
    sc_net_close(ctrl);
    return -1;
}

int sc_udp_open(const sc_chain *chain, int udp_hack, sc_udp *u, int timeout_ms)
{
    sc_socket_t s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == SC_INVALID_SOCKET)
        return -1;
    if (sc_udp_attach(chain, s, udp_hack, u, timeout_ms) != 0) {
        sc_net_close(s);
        return -1;
    }
    u->owns_udp = 1;
    return 0;
}

int sc_udp_alive(const sc_udp *u)
{
    char junk[256];

    if (!u || u->ctrl == SC_INVALID_SOCKET)
        return 0;

    /* The server never sends anything on the control connection after the
     * association reply, so anything readable is either stray data (drain it)
     * or the EOF/reset that ends the association. */
    for (;;) {
        fd_set rfd;
        struct timeval tv;
        int n;

        FD_ZERO(&rfd);
        FD_SET(u->ctrl, &rfd);
        tv.tv_sec = 0; tv.tv_usec = 0;
        if (select((int)(u->ctrl + 1), &rfd, NULL, NULL, &tv) <= 0)
            return 1;                    /* nothing pending: still open */

        n = (int)recv(u->ctrl, junk, sizeof(junk), 0);
        if (n <= 0)
            return 0;                    /* EOF or error: association is gone */
    }
}

int sc_udp_is_relay(const sc_udp *u, uint32_t src_addr_net)
{
    return u && src_addr_net == u->relay_addr_net;
}

int sc_udp_sendto(const sc_udp *u, const char *dest_host, uint16_t dest_port,
                  const void *data, size_t len)
{
    struct sockaddr_in to;
    unsigned char *pkt;
    size_t n;
    int sent;

    if (!u || !dest_host || len > 65507 - SC_UDP_MAX_HDR)
        return -1;
    if (!sc_udp_alive(u)) {
        sc_log(SC_LOG_WARN, "UDP association is gone (control connection closed)");
        return -1;
    }

    pkt = (unsigned char *)malloc(len + SC_UDP_MAX_HDR);
    if (!pkt)
        return -1;
    n = sc_udp_pack(dest_host, dest_port, data, len, pkt, len + SC_UDP_MAX_HDR);
    if (n == 0) {
        free(pkt);
        return -1;
    }

    memset(&to, 0, sizeof(to));
    to.sin_family      = AF_INET;
    to.sin_addr.s_addr = u->relay_addr_net;
    to.sin_port        = htons(u->relay_port_host);

    sent = (int)sendto(u->udp, (const char *)pkt, (int)n, 0,
                       (struct sockaddr *)&to, sizeof(to));
    free(pkt);
    return (sent == (int)n) ? (int)len : -1;
}

int sc_udp_recvfrom(const sc_udp *u, sc_endpoint *from, void *buf, size_t cap,
                    int timeout_ms)
{
    unsigned char *pkt;
    size_t pkt_cap;
    uint64_t deadline = sc_now_ms() + (uint64_t)(timeout_ms < 0 ? 0 : timeout_ms);
    int result = 0;

    if (!u || !buf)
        return -1;

    pkt_cap = cap + SC_UDP_MAX_HDR;
    pkt = (unsigned char *)malloc(pkt_cap);
    if (!pkt)
        return -1;

    for (;;) {
        fd_set rfd;
        struct timeval tv;
        struct sockaddr_in src;
        sc_socklen_t sl = (sc_socklen_t)sizeof(src);
        uint64_t now = sc_now_ms();
        uint64_t left = (now >= deadline) ? 0 : deadline - now;
        int n;
        size_t off = 0, dlen;

        FD_ZERO(&rfd);
        FD_SET(u->udp, &rfd);
        tv.tv_sec  = (long)(left / 1000);
        tv.tv_usec = (long)((left % 1000) * 1000);

        n = select((int)(u->udp + 1), &rfd, NULL, NULL, &tv);
        if (n < 0) { result = -1; break; }
        if (n == 0) { result = 0; break; }          /* timeout */

        n = (int)recvfrom(u->udp, (char *)pkt, (int)pkt_cap, 0,
                          (struct sockaddr *)&src, &sl);
        if (n < 0) { result = -1; break; }

        if (!sc_udp_is_relay(u, src.sin_addr.s_addr))
            continue;                                /* not from the relay */
        if (sc_udp_unpack(pkt, (size_t)n, from, &off) != 0)
            continue;                                /* malformed / fragment */

        dlen = (size_t)n - off;
        if (dlen > cap) dlen = cap;
        memcpy(buf, pkt + off, dlen);
        result = (int)dlen;
        break;
    }

    free(pkt);
    return result;
}

void sc_udp_close(sc_udp *u)
{
    if (!u)
        return;
    if (u->ctrl != SC_INVALID_SOCKET)
        sc_net_close(u->ctrl);
    if (u->owns_udp && u->udp != SC_INVALID_SOCKET)
        sc_net_close(u->udp);
    u->ctrl = SC_INVALID_SOCKET;
    u->udp  = SC_INVALID_SOCKET;
}
