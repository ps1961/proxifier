/*
 * sc_chain.c — proxy chain model and sequential chain dialer.
 * C port of sockschain.pas + the single-path logic of Proxy.pas.
 */
#include "sc_proxy.h"
#include "sc_log.h"

#include <string.h>

void sc_chain_init(sc_chain *chain)
{
    if (chain)
        memset(chain, 0, sizeof(*chain));
}

int sc_chain_add(sc_chain *chain, const sc_proxy_item *item)
{
    if (!chain || !item)
        return -1;
    if (chain->count >= SC_MAX_CHAIN) {
        sc_log(SC_LOG_WARN, "sc_chain_add: chain is full (%d)", SC_MAX_CHAIN);
        return -1;
    }
    chain->items[chain->count++] = *item;
    return 0;
}

static int do_handshake(const sc_proxy_item *px, sc_socket_t s,
                        const char *host, uint16_t port, int timeout_ms)
{
    switch (px->version) {
    case SC_PROXY_SOCKS5: return sc_socks5_connect(s, px, host, port, timeout_ms);
    case SC_PROXY_SOCKS4: return sc_socks4_connect(s, px, host, port, timeout_ms);
    case SC_PROXY_HTTP:   return sc_http_connect  (s, px, host, port, timeout_ms);
    default:
        sc_log(SC_LOG_WARN, "unknown proxy version %d for %s", px->version, px->server);
        return -1;
    }
}

/* Collect the in-use hops (indices into chain->items) in order. */
static int collect_hops(const sc_chain *chain, int idx[SC_MAX_CHAIN])
{
    int n = 0, k;
    for (k = 0; k < chain->count; ++k)
        if (chain->items[k].in_use)
            idx[n++] = k;
    return n;
}

/* TCP-connect s to the first hop, then tell hops 0..n-2 to CONNECT to the next
 * hop. Leaves s speaking to hop n-1 (its protocol not yet started). Returns 0
 * on success, -1 on failure. */
static int walk_to_last(const sc_chain *chain, sc_socket_t s,
                        const int *idx, int n, int timeout_ms)
{
    uint32_t first_ip;
    int k;

    if (sc_resolve_ipv4(chain->items[idx[0]].server, &first_ip) != 0)
        return -1;

    if (sc_tcp_connect_fd(s, first_ip, (uint16_t)chain->items[idx[0]].port,
                          timeout_ms) != 0) {
        sc_log(SC_LOG_WARN, "cannot TCP-connect to first proxy %s:%d",
               chain->items[idx[0]].server, chain->items[idx[0]].port);
        return -1;
    }

    for (k = 0; k + 1 < n; ++k) {
        const sc_proxy_item *px   = &chain->items[idx[k]];
        const sc_proxy_item *next = &chain->items[idx[k + 1]];

        sc_log(SC_LOG_SOCKS, "chain hop %d/%d: %s:%d (ver %d) -> %s:%d",
               k + 1, n, px->server, px->port, px->version,
               next->server, next->port);

        if (do_handshake(px, s, next->server, (uint16_t)next->port,
                         timeout_ms) != 0) {
            sc_log(SC_LOG_WARN, "handshake failed at hop %d (%s:%d)",
                   k + 1, px->server, px->port);
            return -1;
        }
    }
    return 0;
}

int sc_chain_attach(const sc_chain *chain, sc_socket_t s,
                    const char *dest_host, uint16_t dest_port, int timeout_ms)
{
    int idx[SC_MAX_CHAIN];
    int n;
    const sc_proxy_item *last;

    if (!chain || !dest_host || s == SC_INVALID_SOCKET) {
        sc_log(SC_LOG_WARN, "sc_chain_attach: bad arguments");
        return -1;
    }

    n = collect_hops(chain, idx);
    if (n == 0) {
        sc_log(SC_LOG_WARN, "sc_chain_attach: no proxy servers in use");
        return -1;
    }

    if (walk_to_last(chain, s, idx, n, timeout_ms) != 0)
        return -1;

    last = &chain->items[idx[n - 1]];
    sc_log(SC_LOG_SOCKS, "chain hop %d/%d: %s:%d (ver %d) -> %s:%u",
           n, n, last->server, last->port, last->version, dest_host, dest_port);

    if (do_handshake(last, s, dest_host, dest_port, timeout_ms) != 0) {
        sc_log(SC_LOG_WARN, "handshake failed at hop %d (%s:%d)",
               n, last->server, last->port);
        return -1;
    }

    sc_log(SC_LOG_SOCKS, "chain established to %s:%u", dest_host, dest_port);
    return 0;
}

int sc_chain_last_version(const sc_chain *chain)
{
    int k;
    if (!chain)
        return 0;
    for (k = chain->count - 1; k >= 0; --k)
        if (chain->items[k].in_use)
            return chain->items[k].version;
    return 0;
}

int sc_chain_reach_last_socks5(const sc_chain *chain, sc_socket_t s,
                               int timeout_ms, const sc_proxy_item **last)
{
    int idx[SC_MAX_CHAIN];
    int n;

    if (!chain || !last || s == SC_INVALID_SOCKET)
        return -1;

    n = collect_hops(chain, idx);
    if (n == 0) {
        sc_log(SC_LOG_WARN, "no proxy servers in use");
        return -1;
    }
    if (chain->items[idx[n - 1]].version != SC_PROXY_SOCKS5) {
        sc_log(SC_LOG_WARN, "BIND/UDP need a SOCKS5 server at the end of the "
                            "chain (last hop %s:%d is not SOCKS5)",
               chain->items[idx[n - 1]].server, chain->items[idx[n - 1]].port);
        return -1;
    }

    if (walk_to_last(chain, s, idx, n, timeout_ms) != 0)
        return -1;

    *last = &chain->items[idx[n - 1]];
    return 0;
}

sc_socket_t sc_chain_connect(const sc_chain *chain,
                             const char *dest_host, uint16_t dest_port,
                             int timeout_ms)
{
    sc_socket_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == SC_INVALID_SOCKET)
        return SC_INVALID_SOCKET;

    if (sc_chain_attach(chain, s, dest_host, dest_port, timeout_ms) != 0) {
        sc_net_close(s);
        return SC_INVALID_SOCKET;
    }
    return s;
}
