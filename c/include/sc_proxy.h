/*
 * sc_proxy.h — proxy chain model and the chain-dial API.
 *
 * C port of sockschain.pas (TSocksChain/TSocksChainItem) plus the
 * single-connection path of Proxy.pas / AbstractProxy.pas.
 */
#ifndef SC_PROXY_H
#define SC_PROXY_H

#include "sc_net.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Proxy protocol versions — values match cfg.pas PROXY_VER_* so existing
 * config files keep working. */
#define SC_PROXY_HTTP   1   /* HTTP CONNECT (RFC 2817) */
#define SC_PROXY_SOCKS4 4   /* SOCKS4 / SOCKS4a        */
#define SC_PROXY_SOCKS5 5   /* SOCKS5 (RFC 1928/1929)  */

#define SC_MAX_HOST 256
#define SC_MAX_USER 256
#define SC_MAX_PASS 256

/* One hop in the proxy chain. */
typedef struct sc_proxy_item {
    char     server[SC_MAX_HOST];
    int      port;
    int      version;      /* SC_PROXY_*            */
    int      in_use;       /* skip if zero          */

    int      auth;         /* use login/password / socks4 ident */
    char     login[SC_MAX_USER];
    char     password[SC_MAX_PASS];
    char     ident[SC_MAX_USER];  /* SOCKS4 user id */

    int      ntlm;                /* HTTP proxy: use NTLM instead of Basic */
    char     domain[SC_MAX_USER]; /* NTLM domain (optional)               */
} sc_proxy_item;

#define SC_MAX_CHAIN 16

typedef struct sc_chain {
    sc_proxy_item items[SC_MAX_CHAIN];
    int           count;
} sc_chain;

/* A network endpoint as carried in SOCKS5 replies: a dotted IPv4 (or textual
 * IPv6) address, or a domain name. */
typedef struct sc_endpoint {
    char     host[SC_MAX_HOST];
    uint16_t port;             /* host order */
} sc_endpoint;

/* Reset a chain to empty. */
void sc_chain_init(sc_chain *chain);

/* Append a hop; returns 0 on success, -1 if the chain is full. */
int  sc_chain_add(sc_chain *chain, const sc_proxy_item *item);

/*
 * Dial dest_host:dest_port through every in-use hop of the chain, in order.
 *
 * dest_host may be a name or a dotted-quad. Names are forwarded to the final
 * proxy for remote resolution (SOCKS5 ATYP_DOMAIN / SOCKS4a / HTTP host),
 * matching the original "remote DNS" behaviour.
 *
 * Returns a connected socket positioned at the destination, or
 * SC_INVALID_SOCKET on failure.
 */
sc_socket_t sc_chain_connect(const sc_chain *chain,
                             const char *dest_host, uint16_t dest_port,
                             int timeout_ms);

/*
 * Like sc_chain_connect but drives an existing, freshly-created socket s
 * (e.g. the application's own socket, as seen by the WinSock hook layer).
 * Connects s to the first hop and runs every handshake on it.
 * Returns 0 on success (s is positioned at the destination), -1 on failure.
 */
int sc_chain_attach(const sc_chain *chain, sc_socket_t s,
                    const char *dest_host, uint16_t dest_port, int timeout_ms);

/* ---- individual protocol handshakes (exposed for reuse/testing) --------
 * Each runs one CONNECT handshake over an already-connected socket s and
 * returns 0 on success, -1 on failure. dest_host/dest_port name the next
 * hop (another proxy) or the final destination. */
int sc_socks5_connect(sc_socket_t s, const sc_proxy_item *px,
                      const char *dest_host, uint16_t dest_port, int timeout_ms);
int sc_socks4_connect(sc_socket_t s, const sc_proxy_item *px,
                      const char *dest_host, uint16_t dest_port, int timeout_ms);
int sc_http_connect(sc_socket_t s, const sc_proxy_item *px,
                    const char *dest_host, uint16_t dest_port, int timeout_ms);

/* ---- SOCKS5 extras (RFC 1928) -----------------------------------------
 * All of these work on a socket that is already connected to the SOCKS5
 * server's TCP port. They return 0 on success, -1 on failure. */

/* Method negotiation + user/password auth only (the common first step). */
int sc_socks5_negotiate(sc_socket_t s, const sc_proxy_item *px, int timeout_ms);

/* BIND, step 1: ask the proxy to listen for one incoming connection from
 * peer_host:peer_port ("0.0.0.0" / port 0 = any). listen_ep receives the
 * address the proxy is listening on — tell the remote peer to connect there. */
int sc_socks5_bind(sc_socket_t s, const sc_proxy_item *px,
                   const char *peer_host, uint16_t peer_port,
                   sc_endpoint *listen_ep, int timeout_ms);

/* BIND, step 2: block until the proxy reports the incoming connection.
 * peer_ep receives the connecting peer's address. After success the socket
 * carries the peer's data stream. */
int sc_socks5_bind_wait(sc_socket_t s, sc_endpoint *peer_ep, int timeout_ms);

/* UDP ASSOCIATE: client_host:client_port is where the client will send its
 * datagrams from ("0.0.0.0" / 0 if unknown). relay receives the proxy's UDP
 * relay endpoint. The association lives as long as this TCP socket stays open. */
int sc_socks5_udp_associate(sc_socket_t s, const sc_proxy_item *px,
                            const char *client_host, uint16_t client_port,
                            sc_endpoint *relay, int timeout_ms);

/* Protocol version (SC_PROXY_*) of the last in-use hop, or 0 if none. UDP and
 * BIND are only possible when this is SC_PROXY_SOCKS5. */
int sc_chain_last_version(const sc_chain *chain);

/* ---- chain helpers for BIND / UDP -------------------------------------
 * Those commands only make sense on the *last* hop, and must be a SOCKS5
 * server. This connects s through every earlier hop (each hop is told to
 * CONNECT to the next hop's server) and stops right before the last hop's own
 * protocol, leaving the socket connected to the last hop's SOCKS5 port.
 * *last receives that hop. Fails if the last in-use hop is not SOCKS5. */
int sc_chain_reach_last_socks5(const sc_chain *chain, sc_socket_t s,
                               int timeout_ms, const sc_proxy_item **last);

#ifdef __cplusplus
}
#endif

#endif /* SC_PROXY_H */
