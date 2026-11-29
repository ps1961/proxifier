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

int sc_chain_attach(const sc_chain *chain, sc_socket_t s,
                    const char *dest_host, uint16_t dest_port, int timeout_ms)
{
    int idx[SC_MAX_CHAIN];
    int n = 0, k;
    uint32_t first_ip;

    if (!chain || !dest_host || s == SC_INVALID_SOCKET) {
        sc_log(SC_LOG_WARN, "sc_chain_attach: bad arguments");
        return -1;
    }

    /* Collect the in-use hops, preserving order. */
    for (k = 0; k < chain->count; ++k)
        if (chain->items[k].in_use)
            idx[n++] = k;

    if (n == 0) {
        sc_log(SC_LOG_WARN, "sc_chain_attach: no proxy servers in use");
        return -1;
    }

    /* TCP-connect the caller's socket to the first hop. */
    if (sc_resolve_ipv4(chain->items[idx[0]].server, &first_ip) != 0)
        return -1;

    if (sc_tcp_connect_fd(s, first_ip, (uint16_t)chain->items[idx[0]].port,
                          timeout_ms) != 0) {
        sc_log(SC_LOG_WARN, "cannot TCP-connect to first proxy %s:%d",
               chain->items[idx[0]].server, chain->items[idx[0]].port);
        return -1;
    }

    /* Walk the chain: each hop is told to reach the next hop, the last the
     * real destination. */
    for (k = 0; k < n; ++k) {
        const sc_proxy_item *px = &chain->items[idx[k]];
        const char *tgt_host;
        uint16_t    tgt_port;

        if (k + 1 < n) {
            tgt_host = chain->items[idx[k + 1]].server;
            tgt_port = (uint16_t)chain->items[idx[k + 1]].port;
        } else {
            tgt_host = dest_host;
            tgt_port = dest_port;
        }

        sc_log(SC_LOG_SOCKS, "chain hop %d/%d: %s:%d (ver %d) -> %s:%u",
               k + 1, n, px->server, px->port, px->version, tgt_host, tgt_port);

        if (do_handshake(px, s, tgt_host, tgt_port, timeout_ms) != 0) {
            sc_log(SC_LOG_WARN, "handshake failed at hop %d (%s:%d)",
                   k + 1, px->server, px->port);
            return -1;
        }
    }

    sc_log(SC_LOG_SOCKS, "chain established to %s:%u", dest_host, dest_port);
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
