/*
 * sc_direct.h — "direct" address/port rules (bypass the proxy chain).
 * C port of direct_addr.pas.
 */
#ifndef SC_DIRECT_H
#define SC_DIRECT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SC_MAX_DIRECT_ADDR 64
#define SC_MAX_DIRECT_PORT 64

typedef struct sc_direct {
    struct {
        uint32_t addr_net;  /* network byte order */
        uint32_t mask_net;  /* network byte order; 0xFFFFFFFF for a host */
    } addr[SC_MAX_DIRECT_ADDR];
    int addr_count;

    uint16_t port[SC_MAX_DIRECT_PORT]; /* host order */
    int port_count;
} sc_direct;

void sc_direct_init(sc_direct *d);

/* Add "a.b.c.d" or "a.b.c.d/bits" (CIDR). Returns 0 on success. */
int  sc_direct_add_addr(sc_direct *d, const char *spec);

/* Add a port (host order). Returns 0 on success. */
int  sc_direct_add_port(sc_direct *d, uint16_t port_host);

/* Loopback (127/8) and null address always count as direct, as in the
 * original. Returns non-zero if the address should bypass the chain. */
int  sc_direct_is_addr(const sc_direct *d, uint32_t addr_net);

/* port_net is in network order (as carried in sockaddr). */
int  sc_direct_is_port(const sc_direct *d, uint16_t port_net);

#ifdef __cplusplus
}
#endif

#endif /* SC_DIRECT_H */
