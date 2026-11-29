/*
 * sc_bind.h — SOCKS5 BIND session over the proxy chain.
 *
 * BIND lets a client *receive* one incoming connection through the proxy (the
 * classic use is FTP active mode). Flow:
 *
 *   1. sc_bind_open()   — the proxy starts listening; listen_ep says where.
 *   2. Tell the remote peer to connect to listen_ep (application protocol).
 *   3. sc_bind_accept() — blocks until the peer connects; peer_ep is its
 *                         address. ctrl now carries the peer's data stream.
 *   4. sc_bind_close().
 *
 * Only the last hop of the chain does the BIND, and it must be SOCKS5; earlier
 * hops just carry the control connection to it.
 */
#ifndef SC_BIND_H
#define SC_BIND_H

#include "sc_proxy.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sc_bind {
    sc_socket_t ctrl;        /* control connection; data stream after accept */
    sc_endpoint listen_ep;   /* where the proxy listens                      */
    int         accepted;    /* non-zero once a peer connected               */
} sc_bind;

/* peer_host:peer_port is the peer expected to connect ("0.0.0.0", 0 = any).
 * Returns 0 on success, -1 on failure (b is then unusable, nothing to close). */
int  sc_bind_open(const sc_chain *chain, const char *peer_host,
                  uint16_t peer_port, sc_bind *b, int timeout_ms);

/* Wait up to timeout_ms for the peer. Returns 0 on success (peer filled in). */
int  sc_bind_accept(sc_bind *b, sc_endpoint *peer, int timeout_ms);

void sc_bind_close(sc_bind *b);

#ifdef __cplusplus
}
#endif

#endif /* SC_BIND_H */
