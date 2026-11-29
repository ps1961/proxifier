/*
 * sc_udp.h — SOCKS5 UDP ASSOCIATE session over the proxy chain.
 *
 * C port of the UDP half of Socks5Proxy.pas / the WSASendTo/WSARecvFrom path of
 * proxy32.dpr. A session holds:
 *   - a TCP control connection to the last hop (a SOCKS5 server). The server
 *     keeps the association alive only while this connection stays open;
 *   - a local UDP socket that talks to the server's UDP relay.
 *
 * Datagrams are wrapped in the RFC 1928 §7 header (RSV RSV FRAG ATYP ADDR PORT)
 * on the way out and unwrapped on the way in. Domain-name addresses work in
 * both directions (the original only handled a fixed 10-byte IPv4 header).
 * Fragmentation (FRAG != 0) is optional in the RFC and is not supported:
 * fragmented datagrams are dropped.
 *
 * Note: the control connection goes through the whole chain, but the UDP
 * datagrams themselves go straight from this host to the last hop's relay —
 * UDP cannot be tunnelled through earlier TCP-only hops.
 */
#ifndef SC_UDP_H
#define SC_UDP_H

#include "sc_proxy.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sc_udp {
    sc_socket_t ctrl;             /* TCP control connection                 */
    sc_socket_t udp;              /* local UDP socket                       */
    int         owns_udp;         /* close udp in sc_udp_close()            */
    uint32_t    relay_addr_net;   /* proxy relay, IPv4, network order       */
    uint16_t    relay_port_host;  /* proxy relay port, host order           */
} sc_udp;

/* Create a UDP socket and associate it. udp_hack != 0 advertises 0.0.0.0:0
 * (for proxies behind NAT that cannot match the client address; the original's
 * "UDPHack" option). Returns 0 on success, -1 on failure. */
int  sc_udp_open(const sc_chain *chain, int udp_hack, sc_udp *u, int timeout_ms);

/* Same, but associate an existing UDP socket (e.g. one owned by a hooked
 * application). The socket is bound to an ephemeral port if it is not bound
 * yet, and is NOT closed by sc_udp_close(). */
int  sc_udp_attach(const sc_chain *chain, sc_socket_t udp_sock, int udp_hack,
                   sc_udp *u, int timeout_ms);

/* Send len bytes to dest_host:dest_port through the relay (dest_host: IPv4
 * literal or domain name, resolved by the proxy). Returns len on success,
 * -1 on failure (including a dead association). */
int  sc_udp_sendto(const sc_udp *u, const char *dest_host, uint16_t dest_port,
                   const void *data, size_t len);

/* Receive one relayed datagram. Packets not coming from the relay, malformed
 * ones and fragments are skipped. Returns the payload bytes copied into buf
 * (truncated to cap), 0 on timeout, -1 on error. */
int  sc_udp_recvfrom(const sc_udp *u, sc_endpoint *from, void *buf, size_t cap,
                     int timeout_ms);

/* True while the control connection is still open (association is alive). */
int  sc_udp_alive(const sc_udp *u);

/* True if src (network order) is the relay's address. */
int  sc_udp_is_relay(const sc_udp *u, uint32_t src_addr_net);

void sc_udp_close(sc_udp *u);

/* ---- datagram framing (exposed for the hook layer and tests) -------------
 * Largest possible header: RSV(2) FRAG(1) ATYP(1) LEN(1) NAME(255) PORT(2). */
#define SC_UDP_MAX_HDR 262

/* Wrap data for sending to host:port. Returns the packet length written into
 * out, or 0 if the host is invalid or cap is too small. */
size_t sc_udp_pack(const char *host, uint16_t port, const void *data,
                   size_t len, unsigned char *out, size_t cap);

/* Parse a relayed packet. On success (0) fills *from and *data_off (offset of
 * the payload within pkt). Returns -1 if malformed, -2 if fragmented. */
int    sc_udp_unpack(const unsigned char *pkt, size_t len, sc_endpoint *from,
                     size_t *data_off);

#ifdef __cplusplus
}
#endif

#endif /* SC_UDP_H */
