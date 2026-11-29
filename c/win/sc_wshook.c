/*
 * sc_wshook.c — WinSock interception: TCP connect, DNS and SOCKS5 UDP.
 * Port of ws_hook.pas and the UDP paths of proxy32.dpr.
 *
 * TCP: connect()/WSAConnect() are routed through the proxy chain (blocking, or
 * on a worker thread for WSAAsyncSelect clients). DNS returns pseudo addresses
 * so names are resolved remotely.
 *
 * UDP: when the last hop of the chain is SOCKS5, datagrams to proxied
 * destinations are wrapped for the proxy's UDP relay (SOCKS5 UDP ASSOCIATE) and
 * relayed datagrams are unwrapped on receive. The application's own UDP socket
 * is the one associated, so its bound port is what the proxy sees. Supported:
 * sendto/recvfrom, blocking WSASendTo/WSARecvFrom, and "connected" UDP sockets
 * (connect + send/recv). Overlapped WSASendTo/WSARecvFrom on a proxied socket
 * are refused (WSAEOPNOTSUPP) rather than sent around the proxy.
 */
#include "sc_wshook.h"
#include "sc_iathook.h"
#include "sc_connmgr.h"
#include "sc_dns.h"
#include "sc_proxy.h"
#include "sc_udp.h"
#include "sc_net.h"
#include "sc_log.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdlib.h>
#include <string.h>

#define WS2 "ws2_32.dll"
#define WS1 "wsock32.dll"

/* ---- saved originals (call-through) ------------------------------------ */
typedef int (WSAAPI *pfn_connect)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *pfn_wsaconnect)(SOCKET, const struct sockaddr *, int,
                                     LPWSABUF, LPWSABUF, LPQOS, LPQOS);
typedef struct hostent *(WSAAPI *pfn_gethostbyname)(const char *);
typedef int (WSAAPI *pfn_getaddrinfo)(const char *, const char *,
                                      const struct addrinfo *, struct addrinfo **);
typedef void (WSAAPI *pfn_freeaddrinfo)(struct addrinfo *);
typedef int (WSAAPI *pfn_wsaasyncselect)(SOCKET, HWND, u_int, long);
typedef int (WSAAPI *pfn_select)(int, fd_set *, fd_set *, fd_set *,
                                 const struct timeval *);
typedef int (WSAAPI *pfn_closesocket)(SOCKET);
typedef int (WSAAPI *pfn_send)(SOCKET, const char *, int, int);
typedef int (WSAAPI *pfn_recv)(SOCKET, char *, int, int);
typedef int (WSAAPI *pfn_sendto)(SOCKET, const char *, int, int,
                                 const struct sockaddr *, int);
typedef int (WSAAPI *pfn_recvfrom)(SOCKET, char *, int, int,
                                   struct sockaddr *, int *);
typedef int (WSAAPI *pfn_wsasendto)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD,
                                    const struct sockaddr *, int, LPWSAOVERLAPPED,
                                    LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WSAAPI *pfn_wsarecvfrom)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD,
                                      struct sockaddr *, LPINT, LPWSAOVERLAPPED,
                                      LPWSAOVERLAPPED_COMPLETION_ROUTINE);

static pfn_connect        orig_connect;
static pfn_wsaconnect     orig_wsaconnect;
static pfn_gethostbyname  orig_gethostbyname;
static pfn_getaddrinfo    orig_getaddrinfo;
static pfn_freeaddrinfo   orig_freeaddrinfo;
static pfn_wsaasyncselect orig_wsaasyncselect;
static pfn_select         orig_select;
static pfn_closesocket    orig_closesocket;
static pfn_send           orig_send;
static pfn_recv           orig_recv;
static pfn_sendto         orig_sendto;
static pfn_recvfrom       orig_recvfrom;
static pfn_wsasendto      orig_wsasendto;
static pfn_wsarecvfrom    orig_wsarecvfrom;

static int              g_installed = 0;
static CRITICAL_SECTION g_udp_cs;      /* serialises UDP association setup */
static int              g_udp_cs_ready = 0;
static int              g_warned_no_socks5 = 0;

/* ---- classification ---------------------------------------------------- */

enum { DEST_PROXY = 0, DEST_DIRECT = 1, DEST_FOREIGN = -1, DEST_BADPSEUDO = -2 };

/* Decide what to do with a destination sockaddr. For DEST_PROXY, host/port_host
 * (host >= 256 bytes) hold the name or dotted address to give the proxy. */
static int classify(const struct sockaddr *name, int namelen,
                    char *host, uint16_t *port_host)
{
    const struct sockaddr_in *sin = (const struct sockaddr_in *)name;
    uint32_t dst;

    if (!name || namelen < (int)sizeof(struct sockaddr_in)
        || sin->sin_family != AF_INET)
        return DEST_FOREIGN;

    dst = sin->sin_addr.s_addr;
    *port_host = ntohs(sin->sin_port);

    if (dst == 0)
        return DEST_DIRECT;                    /* INADDR_ANY: never proxied */

    if (sc_dns_is_pseudo(dst)) {
        const char *n = sc_dns_find(dst);
        if (!n)
            return DEST_BADPSEUDO;
        strncpy(host, n, 255);
        host[255] = '\0';
        return DEST_PROXY;
    }

    if (sc_direct_is_addr(&sc_g_cfg.direct, dst)
        || sc_direct_is_port(&sc_g_cfg.direct, sin->sin_port))
        return DEST_DIRECT;

    sc_ip_str(dst, host, 256);
    return DEST_PROXY;
}

static int sock_type(SOCKET s)
{
    int t = 0, l = (int)sizeof(t);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&t, &l) != 0)
        return 0;
    return t;
}

/* ---- UDP tunnelling ---------------------------------------------------- */

/* Make sure s has an open association. Returns 1 = tunnel through *out,
 * 0 = not applicable (send direct), -1 = could not establish (fail closed). */
static int udp_route(SOCKET s, sc_udp_state **out)
{
    sc_udp_state *st = sc_conn_udp_get(s);
    int rc = 1;

    if (st && st->open) {
        *out = st;
        return 1;
    }
    if (sock_type(s) != SOCK_DGRAM)
        return 0;
    if (sc_chain_last_version(&sc_g_cfg.chain) != SC_PROXY_SOCKS5) {
        if (!g_warned_no_socks5) {
            g_warned_no_socks5 = 1;
            sc_log(SC_LOG_WARN, "UDP is only proxied through a SOCKS5 server at "
                                "the end of the chain; sending UDP directly");
        }
        return 0;
    }

    EnterCriticalSection(&g_udp_cs);
    st = sc_conn_udp_ensure(s);
    if (!st) {
        rc = -1;
    } else if (!st->open) {
        if (sc_udp_attach(&sc_g_cfg.chain, s, sc_g_cfg.udp_hack, &st->sess,
                          sc_g_cfg.timeout_ms) == 0) {
            st->open = 1;
            sc_log(SC_LOG_CONN, "UDP association opened for socket %u",
                   (unsigned)s);
        } else {
            sc_log(SC_LOG_WARN, "UDP association failed for socket %u",
                   (unsigned)s);
            rc = -1;
        }
    }
    LeaveCriticalSection(&g_udp_cs);

    if (rc == 1)
        *out = st;
    return rc;
}

/* Send through the relay; if the association died, re-establish it once. */
static int udp_send(SOCKET s, sc_udp_state *st, const char *host, uint16_t port,
                    const void *data, size_t len)
{
    int n = sc_udp_sendto(&st->sess, host, port, data, len);

    if (n < 0 && !sc_udp_alive(&st->sess)) {
        EnterCriticalSection(&g_udp_cs);
        if (st->open && !sc_udp_alive(&st->sess)) {
            sc_udp_close(&st->sess);
            st->open = 0;
        }
        LeaveCriticalSection(&g_udp_cs);
        if (udp_route(s, &st) == 1)
            n = sc_udp_sendto(&st->sess, host, port, data, len);
    }
    return n;
}

/* Build the "from" address the application sees for a relayed datagram. */
static void fill_from(struct sockaddr *from, int *fromlen, const sc_endpoint *ep)
{
    struct sockaddr_in sa;
    uint32_t ip;

    if (!from || !fromlen || *fromlen < (int)sizeof(sa))
        return;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(ep->port);
    if (sc_parse_ipv4(ep->host, &ip) == 0)
        sa.sin_addr.s_addr = ip;
    else
        sa.sin_addr.s_addr = sc_dns_resolve(ep->host);   /* pseudo address */
    memcpy(from, &sa, sizeof(sa));
    *fromlen = (int)sizeof(sa);
}

/* recvfrom() for a socket with an open association. Relayed datagrams are
 * unwrapped; datagrams from anyone else (e.g. a direct LAN peer) are passed
 * through untouched; malformed relay packets and fragments are dropped. */
static int tunnel_recvfrom(SOCKET s, sc_udp_state *st, char *buf, int len,
                           int flags, struct sockaddr *from, int *fromlen)
{
    int cap = len + SC_UDP_MAX_HDR;
    char *tmp = (char *)malloc((size_t)cap);

    if (!tmp) {
        WSASetLastError(WSAENOBUFS);
        return SOCKET_ERROR;
    }

    for (;;) {
        struct sockaddr_in src;
        int sl = (int)sizeof(src);
        int n = orig_recvfrom(s, tmp, cap, flags, (struct sockaddr *)&src, &sl);

        if (n == SOCKET_ERROR) {
            int err = WSAGetLastError();
            free(tmp);
            WSASetLastError(err);
            return SOCKET_ERROR;
        }

        if (sc_udp_is_relay(&st->sess, src.sin_addr.s_addr)) {
            sc_endpoint ep;
            size_t off = 0;

            if (sc_udp_unpack((const unsigned char *)tmp, (size_t)n, &ep, &off) == 0) {
                size_t dlen = (size_t)n - off;
                size_t copy = dlen > (size_t)len ? (size_t)len : dlen;
                memcpy(buf, tmp + off, copy);
                fill_from(from, fromlen, &ep);
                free(tmp);
                if (dlen > (size_t)len) {
                    WSASetLastError(WSAEMSGSIZE);
                    return SOCKET_ERROR;
                }
                return (int)dlen;
            }
            /* malformed or fragmented: drop it */
            sc_log(SC_LOG_DEBUG, "dropped malformed/fragmented relay datagram");
            if (flags & MSG_PEEK) {          /* it is still queued: consume it */
                char d;
                orig_recvfrom(s, &d, 1, 0, NULL, NULL);
            }
            continue;
        }

        /* Not from the relay: a direct peer. Deliver as-is. */
        {
            int copy = n > len ? len : n;
            memcpy(buf, tmp, (size_t)copy);
            if (from && fromlen && *fromlen >= (int)sizeof(src)) {
                memcpy(from, &src, sizeof(src));
                *fromlen = (int)sizeof(src);
            }
            free(tmp);
            if (n > len) {
                WSASetLastError(WSAEMSGSIZE);
                return SOCKET_ERROR;
            }
            return n;
        }
    }
}

/* ---- TCP / UDP connect ------------------------------------------------- */

/* Returns the connect() result when the call was handled (*handled = 1), or
 * leaves *handled = 0 so the caller passes it to the real function. */
static int try_connect(SOCKET s, const struct sockaddr *name, int namelen,
                       int *handled)
{
    char host[256];
    uint16_t port = 0;
    int cls = classify(name, namelen, host, &port);
    int type;
    sc_conn *c;

    *handled = 0;
    if (cls == DEST_FOREIGN)
        return 0;
    if (cls == DEST_BADPSEUDO) {
        sc_log(SC_LOG_WARN, "connect: unknown pseudo address");
        *handled = 1;
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    if (cls == DEST_DIRECT) {
        sc_log(SC_LOG_CONN, "direct connect (bypass)");
        return 0;
    }

    type = sock_type(s);

    if (type == SOCK_DGRAM) {
        /* "Connected" UDP: remember the default destination and keep the
         * socket unconnected, so datagrams from the relay are not filtered out
         * by the kernel. send()/recv() are tunnelled by their own hooks. */
        sc_udp_state *st;
        if (sc_chain_last_version(&sc_g_cfg.chain) != SC_PROXY_SOCKS5)
            return 0;                          /* UDP goes direct */
        st = sc_conn_udp_ensure(s);
        if (!st) {
            *handled = 1;
            WSASetLastError(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        strncpy(st->dest_host, host, sizeof(st->dest_host) - 1);
        st->dest_host[sizeof(st->dest_host) - 1] = '\0';
        st->dest_port = port;
        st->connected = 1;
        sc_log(SC_LOG_CONN, "intercepted UDP connect -> %s:%u", host, port);
        *handled = 1;
        return 0;
    }

    if (type != SOCK_STREAM)
        return 0;                              /* raw etc.: not ours */

    *handled = 1;
    sc_log(SC_LOG_CONN, "intercepted connect -> %s:%u", host, port);

    /* If the client armed FD_CONNECT via WSAAsyncSelect, run the handshake on
     * a worker thread and return WSAEWOULDBLOCK now (async semantics). */
    c = sc_conn_get(s);
    if (c && c->async) {
        strncpy(c->host, host, sizeof(c->host) - 1);
        c->host[sizeof(c->host) - 1] = '\0';
        c->port  = port;
        c->state = SC_CS_CONNECTING;
        if (sc_conn_start_async(c) == 0) {
            WSASetLastError(WSAEWOULDBLOCK);
            return SOCKET_ERROR;
        }
        c->state = SC_CS_ESTABLISHED;          /* could not spawn: go blocking */
    }

    /* Blocking path: establish synchronously. */
    if (sc_chain_attach(&sc_g_cfg.chain, s, host, port,
                        sc_g_cfg.timeout_ms) != 0) {
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    return 0; /* app believes it connected straight to the destination */
}

/* ---- hook entry points ------------------------------------------------- */

static int WSAAPI Hook_connect(SOCKET s, const struct sockaddr *name, int namelen)
{
    int handled, r = try_connect(s, name, namelen, &handled);
    return handled ? r : orig_connect(s, name, namelen);
}

static int WSAAPI Hook_WSAConnect(SOCKET s, const struct sockaddr *name,
                                  int namelen, LPWSABUF caller, LPWSABUF callee,
                                  LPQOS sqos, LPQOS gqos)
{
    int handled, r = try_connect(s, name, namelen, &handled);
    return handled ? r : orig_wsaconnect(s, name, namelen, caller, callee, sqos, gqos);
}

static int WSAAPI Hook_sendto(SOCKET s, const char *buf, int len, int flags,
                              const struct sockaddr *to, int tolen)
{
    char host[256];
    uint16_t port = 0;
    sc_udp_state *st = NULL;
    int cls, r, n;

    if (!to)
        return orig_sendto(s, buf, len, flags, to, tolen);
    cls = classify(to, tolen, host, &port);
    if (cls == DEST_DIRECT || cls == DEST_FOREIGN)
        return orig_sendto(s, buf, len, flags, to, tolen);
    if (cls == DEST_BADPSEUDO) {
        WSASetLastError(WSAEHOSTUNREACH);
        return SOCKET_ERROR;
    }

    r = udp_route(s, &st);
    if (r == 0)
        return orig_sendto(s, buf, len, flags, to, tolen);
    if (r < 0) {
        WSASetLastError(WSAENETUNREACH);
        return SOCKET_ERROR;
    }

    n = udp_send(s, st, host, port, buf, (size_t)len);
    if (n < 0) {
        WSASetLastError(WSAENETUNREACH);
        return SOCKET_ERROR;
    }
    sc_log(SC_LOG_CONN, "UDP sendto %s:%u (%d bytes) via relay", host, port, n);
    return n;
}

static int WSAAPI Hook_recvfrom(SOCKET s, char *buf, int len, int flags,
                                struct sockaddr *from, int *fromlen)
{
    sc_udp_state *st = sc_conn_udp_get(s);
    if (st && st->open)
        return tunnel_recvfrom(s, st, buf, len, flags, from, fromlen);
    return orig_recvfrom(s, buf, len, flags, from, fromlen);
}

static int WSAAPI Hook_send(SOCKET s, const char *buf, int len, int flags)
{
    if (sc_conn_udp_any()) {
        sc_udp_state *st = sc_conn_udp_get(s);
        if (st && st->connected) {
            int r = udp_route(s, &st);
            int n;
            if (r < 0) {
                WSASetLastError(WSAENETUNREACH);
                return SOCKET_ERROR;
            }
            if (r == 1) {
                n = udp_send(s, st, st->dest_host, st->dest_port, buf, (size_t)len);
                if (n < 0) {
                    WSASetLastError(WSAENETUNREACH);
                    return SOCKET_ERROR;
                }
                return n;
            }
        }
    }
    return orig_send(s, buf, len, flags);
}

static int WSAAPI Hook_recv(SOCKET s, char *buf, int len, int flags)
{
    if (sc_conn_udp_any()) {
        sc_udp_state *st = sc_conn_udp_get(s);
        if (st && st->connected && st->open)
            return tunnel_recvfrom(s, st, buf, len, flags, NULL, NULL);
    }
    return orig_recv(s, buf, len, flags);
}

static int WSAAPI Hook_WSASendTo(SOCKET s, LPWSABUF bufs, DWORD cnt, LPDWORD sent,
                                 DWORD flags, const struct sockaddr *to, int tolen,
                                 LPWSAOVERLAPPED ov,
                                 LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    char host[256];
    uint16_t port = 0;
    sc_udp_state *st = NULL;
    int cls, r;
    size_t total = 0, off = 0;
    DWORD i;
    char *tmp;
    int n;

#define PASS() orig_wsasendto(s, bufs, cnt, sent, flags, to, tolen, ov, cr)
    if (!to)
        return PASS();
    cls = classify(to, tolen, host, &port);
    if (cls == DEST_DIRECT || cls == DEST_FOREIGN)
        return PASS();
    if (cls == DEST_BADPSEUDO) {
        WSASetLastError(WSAEHOSTUNREACH);
        return SOCKET_ERROR;
    }
    r = udp_route(s, &st);
    if (r == 0)
        return PASS();
    if (r < 0) {
        WSASetLastError(WSAENETUNREACH);
        return SOCKET_ERROR;
    }
#undef PASS

    if (ov || cr) {
        /* Cannot wrap an asynchronous send; refuse instead of leaking it. */
        sc_log(SC_LOG_WARN, "overlapped WSASendTo on a proxied UDP socket is "
                            "not supported");
        WSASetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    }

    for (i = 0; i < cnt; ++i)
        total += bufs[i].len;
    if (total > 65507 - SC_UDP_MAX_HDR) {
        WSASetLastError(WSAEMSGSIZE);
        return SOCKET_ERROR;
    }
    tmp = (char *)malloc(total ? total : 1);
    if (!tmp) {
        WSASetLastError(WSAENOBUFS);
        return SOCKET_ERROR;
    }
    for (i = 0; i < cnt; ++i) {
        memcpy(tmp + off, bufs[i].buf, bufs[i].len);
        off += bufs[i].len;
    }

    n = udp_send(s, st, host, port, tmp, total);
    free(tmp);
    if (n < 0) {
        WSASetLastError(WSAENETUNREACH);
        return SOCKET_ERROR;
    }
    if (sent)
        *sent = (DWORD)n;
    return 0;
}

static int WSAAPI Hook_WSARecvFrom(SOCKET s, LPWSABUF bufs, DWORD cnt,
                                   LPDWORD recvd, LPDWORD flags,
                                   struct sockaddr *from, LPINT fromlen,
                                   LPWSAOVERLAPPED ov,
                                   LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    sc_udp_state *st = sc_conn_udp_get(s);
    size_t total = 0, off = 0;
    DWORD i;
    char *tmp;
    int n, err = 0;

    if (!st || !st->open)
        return orig_wsarecvfrom(s, bufs, cnt, recvd, flags, from, fromlen, ov, cr);

    if (ov || cr) {
        sc_log(SC_LOG_WARN, "overlapped WSARecvFrom on a proxied UDP socket is "
                            "not supported");
        WSASetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    }

    for (i = 0; i < cnt; ++i)
        total += bufs[i].len;
    tmp = (char *)malloc(total ? total : 1);
    if (!tmp) {
        WSASetLastError(WSAENOBUFS);
        return SOCKET_ERROR;
    }

    n = tunnel_recvfrom(s, st, tmp, (int)total, flags ? (int)*flags : 0,
                        from, fromlen);
    if (n < 0) {
        err = WSAGetLastError();
        /* a truncated datagram still delivers `total` bytes */
        n = (err == WSAEMSGSIZE) ? (int)total : 0;
    }

    for (i = 0; i < cnt && off < (size_t)n; ++i) {
        size_t c = (size_t)n - off;
        if (c > bufs[i].len) c = bufs[i].len;
        memcpy(bufs[i].buf, tmp + off, c);
        off += c;
    }
    free(tmp);

    if (recvd)
        *recvd = (DWORD)n;
    if (err) {
        WSASetLastError(err);
        return SOCKET_ERROR;
    }
    return 0;
}

static struct hostent *WSAAPI Hook_gethostbyname(const char *name)
{
    if (sc_g_cfg.resolve_dns == 0)                 /* local only */
        return orig_gethostbyname(name);
    if (sc_g_cfg.resolve_dns == 1) {               /* local, then pseudo */
        struct hostent *he = orig_gethostbyname(name);
        if (he)
            return he;
    }
    return sc_dns_gethostbyname(name);             /* remote (pseudo) */
}

static int WSAAPI Hook_getaddrinfo(const char *node, const char *service,
                                   const struct addrinfo *hints,
                                   struct addrinfo **res)
{
    if (sc_g_cfg.resolve_dns == 0)
        return orig_getaddrinfo(node, service, hints, res);
    if (sc_g_cfg.resolve_dns == 1) {
        int rc = orig_getaddrinfo(node, service, hints, res);
        if (rc == 0)
            return rc;
    }
    return sc_dns_getaddrinfo(node, service, hints, res);
}

static int WSAAPI Hook_WSAAsyncSelect(SOCKET s, HWND hWnd, u_int wMsg, long lEvent)
{
    /* Remember the request so our worker can post FD_CONNECT itself; let
     * WinSock manage the other events (we strip FD_CONNECT from it). */
    sc_conn_set_async(s, hWnd, wMsg, lEvent);
    return orig_wsaasyncselect(s, hWnd, wMsg, lEvent & ~FD_CONNECT);
}

static int WSAAPI Hook_select(int nfds, fd_set *rd, fd_set *wr, fd_set *ex,
                              const struct timeval *tv)
{
    /* Hide sockets whose chain handshake is still in progress, so the client
     * does not treat them as connected early (mirrors TProxyArray.SelectSockets). */
    fd_set *sets[2];
    int si, i;

    sets[0] = rd;
    sets[1] = wr;
    for (si = 0; si < 2; ++si) {
        fd_set *fs = sets[si];
        if (!fs)
            continue;
        for (i = (int)fs->fd_count - 1; i >= 0; --i) {
            SOCKET s = fs->fd_array[i];
            if (sc_conn_is_connecting(s)) {
                /* remove entry i by swapping with the last */
                fs->fd_array[i] = fs->fd_array[fs->fd_count - 1];
                fs->fd_count--;
            }
        }
    }
    return orig_select(nfds, rd, wr, ex, tv);
}

static int WSAAPI Hook_closesocket(SOCKET s)
{
    sc_conn_del(s);
    return orig_closesocket(s);
}

static void WSAAPI Hook_freeaddrinfo(struct addrinfo *ai)
{
    /* Our synthetic results are plain malloc'd; the OS ones are not. We only
     * ever hand back our own from Hook_getaddrinfo in remote mode, so free
     * them our way; in mixed mode an OS result may reach here, so prefer the
     * original when available. */
    if (orig_freeaddrinfo && sc_g_cfg.resolve_dns != 2)
        orig_freeaddrinfo(ai);
    else
        sc_dns_freeaddrinfo(ai);
}

/* ---- install / remove -------------------------------------------------- */

/* Table-driven so the same list serves install, remove, refresh (patch newly
 * loaded modules) and GetProcAddress redirection. */
typedef struct {
    const char *name;
    void       *newfn;
    void      **origslot;
} sc_hook_ent;

static const sc_hook_ent g_hooks[] = {
    { "connect",        (void *)Hook_connect,        (void **)&orig_connect        },
    { "WSAConnect",     (void *)Hook_WSAConnect,     (void **)&orig_wsaconnect     },
    { "gethostbyname",  (void *)Hook_gethostbyname,  (void **)&orig_gethostbyname  },
    { "getaddrinfo",    (void *)Hook_getaddrinfo,    (void **)&orig_getaddrinfo    },
    { "freeaddrinfo",   (void *)Hook_freeaddrinfo,   (void **)&orig_freeaddrinfo   },
    { "WSAAsyncSelect", (void *)Hook_WSAAsyncSelect, (void **)&orig_wsaasyncselect },
    { "select",         (void *)Hook_select,         (void **)&orig_select         },
    { "closesocket",    (void *)Hook_closesocket,    (void **)&orig_closesocket    },
    { "send",           (void *)Hook_send,           (void **)&orig_send           },
    { "recv",           (void *)Hook_recv,           (void **)&orig_recv           },
    { "sendto",         (void *)Hook_sendto,         (void **)&orig_sendto         },
    { "recvfrom",       (void *)Hook_recvfrom,       (void **)&orig_recvfrom       },
    { "WSASendTo",      (void *)Hook_WSASendTo,      (void **)&orig_wsasendto      },
    { "WSARecvFrom",    (void *)Hook_WSARecvFrom,    (void **)&orig_wsarecvfrom    },
};
#define G_HOOK_COUNT ((int)(sizeof(g_hooks) / sizeof(g_hooks[0])))

/* Programs linked against the legacy wsock32.dll import these by that name;
 * its entry points forward to ws2_32, so patch those import tables too. */
static void patch_wsock32(const sc_hook_ent *h)
{
    HMODULE w1 = GetModuleHandleA(WS1);
    void *o;
    if (!w1)
        return;
    o = (void *)GetProcAddress(w1, h->name);
    if (o && o != h->newfn)
        sc_iat_hook_all_modules(WS1, o, h->newfn);
}

int sc_wshook_install(void)
{
    int i, n;

    if (g_installed)
        return 0;

    InitializeCriticalSection(&g_udp_cs);
    g_udp_cs_ready = 1;
    sc_conn_init();

    for (i = 0; i < G_HOOK_COUNT; ++i) {
        void *orig = sc_iat_install(WS2, g_hooks[i].name, g_hooks[i].newfn, &n);
        if (g_hooks[i].origslot)
            *g_hooks[i].origslot = orig;
        patch_wsock32(&g_hooks[i]);
    }

    if (!orig_connect) {
        sc_log(SC_LOG_WARN, "sc_wshook_install: failed to hook connect()");
        return -1;
    }

    g_installed = 1;
    sc_log(SC_LOG_INJ, "WinSock hooks installed");
    return 0;
}

/* Re-apply hooks across all modules — called after a new DLL is loaded so a
 * late-bound ws2_32 importer gets patched too (portable stand-in for EAT
 * hooking). Idempotent: already-patched thunks are skipped. */
void sc_wshook_refresh(void)
{
    int i, n;
    if (!g_installed)
        return;
    for (i = 0; i < G_HOOK_COUNT; ++i) {
        sc_iat_install(WS2, g_hooks[i].name, g_hooks[i].newfn, &n);
        patch_wsock32(&g_hooks[i]);
    }
}

/* If `orig` is one of the real functions we replaced, return our hook. Used by
 * the GetProcAddress hook so dynamic resolution hands back the hook. */
void *sc_wshook_lookup(void *orig)
{
    int i;
    if (!g_installed || !orig)
        return NULL;
    for (i = 0; i < G_HOOK_COUNT; ++i)
        if (g_hooks[i].origslot && *g_hooks[i].origslot == orig)
            return g_hooks[i].newfn;
    return NULL;
}

void sc_wshook_remove(void)
{
    int i;
    HMODULE w1;

    if (!g_installed)
        return;
    w1 = GetModuleHandleA(WS1);
    for (i = 0; i < G_HOOK_COUNT; ++i) {
        void *orig = g_hooks[i].origslot ? *g_hooks[i].origslot : NULL;
        if (!orig)
            continue;
        sc_iat_hook_all_modules(WS2, g_hooks[i].newfn, orig);
        if (w1) {
            void *o = (void *)GetProcAddress(w1, g_hooks[i].name);
            if (o)
                sc_iat_hook_all_modules(WS1, g_hooks[i].newfn, o);
        }
    }

    sc_conn_fini();
    if (g_udp_cs_ready) {
        DeleteCriticalSection(&g_udp_cs);
        g_udp_cs_ready = 0;
    }
    g_installed = 0;
    sc_log(SC_LOG_INJ, "WinSock hooks removed");
}
