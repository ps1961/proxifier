/*
 * sc_dns.h — pseudo-DNS mapping for transparent remote resolution.
 *
 * C port of inject/dns.pas (TAllocatedHosts).
 *
 * When "remote DNS" is in effect, a hooked gethostbyname/getaddrinfo returns a
 * synthetic "pseudo" address of the form 0.0.x.y instead of resolving the name
 * locally. The application then connect()s to that pseudo address; the hooked
 * connect recognises it (low 16 bits of the network-order s_addr are zero),
 * looks the name back up, and hands the name to the proxy for remote
 * resolution. This keeps DNS off the local network entirely.
 *
 * Windows-only (uses winsock types).
 */
#ifndef SC_DNS_H
#define SC_DNS_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void sc_dns_init(void);
void sc_dns_fini(void);

/* Assign (or fetch) a pseudo address for host. Returns it in network order. */
uint32_t sc_dns_resolve(const char *host);

/* True if s_addr (network order, as stored in sockaddr_in) is a pseudo addr. */
int sc_dns_is_pseudo(uint32_t s_addr_net);

/* Reverse a pseudo address to its hostname, or NULL if unknown. */
const char *sc_dns_find(uint32_t s_addr_net);

/* hooked-call helpers (mirror my_gethostbyname / my_getaddrinfo) ---------- */

/* Returns a static HOSTENT holding one pseudo address for host. */
struct hostent *sc_dns_gethostbyname(const char *host);

/* Builds an addrinfo chain with a single pseudo (or reverse-resolved) result.
 * Returns 0 on success (sets *res), or a WSA* error code. */
int  sc_dns_getaddrinfo(const char *node, const char *service,
                        const struct addrinfo *hints, struct addrinfo **res);
void sc_dns_freeaddrinfo(struct addrinfo *ai);

#ifdef __cplusplus
}
#endif

#endif /* SC_DNS_H */
