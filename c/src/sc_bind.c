/*
 * sc_bind.c — SOCKS5 BIND session over the proxy chain.
 */
#include "sc_bind.h"
#include "sc_log.h"

#include <string.h>

/* "0.0.0.0" / "" / "::" mean "the server's own address" in a SOCKS5 reply. */
static int is_unspecified(const char *host)
{
    return host[0] == '\0' || strcmp(host, "0.0.0.0") == 0 ||
           strcmp(host, "::") == 0;
}

int sc_bind_open(const sc_chain *chain, const char *peer_host,
                 uint16_t peer_port, sc_bind *b, int timeout_ms)
{
    const sc_proxy_item *last = NULL;
    sc_socket_t s;

    if (!chain || !peer_host || !b)
        return -1;
    memset(b, 0, sizeof(*b));
    b->ctrl = SC_INVALID_SOCKET;

    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == SC_INVALID_SOCKET)
        return -1;

    if (sc_chain_reach_last_socks5(chain, s, timeout_ms, &last) != 0 ||
        sc_socks5_bind(s, last, peer_host, peer_port, &b->listen_ep,
                       timeout_ms) != 0) {
        sc_net_close(s);
        return -1;
    }

    /* The proxy may say "0.0.0.0": then it listens on the address we used to
     * reach it. Give the caller something it can actually hand to the peer. */
    if (is_unspecified(b->listen_ep.host)) {
        strncpy(b->listen_ep.host, last->server, sizeof(b->listen_ep.host) - 1);
        b->listen_ep.host[sizeof(b->listen_ep.host) - 1] = '\0';
    }

    b->ctrl = s;
    return 0;
}

int sc_bind_accept(sc_bind *b, sc_endpoint *peer, int timeout_ms)
{
    if (!b || b->ctrl == SC_INVALID_SOCKET || b->accepted)
        return -1;

    if (sc_socks5_bind_wait(b->ctrl, peer, timeout_ms) != 0)
        return -1;

    b->accepted = 1;
    return 0;
}

void sc_bind_close(sc_bind *b)
{
    if (!b)
        return;
    if (b->ctrl != SC_INVALID_SOCKET)
        sc_net_close(b->ctrl);
    b->ctrl = SC_INVALID_SOCKET;
    b->accepted = 0;
}
