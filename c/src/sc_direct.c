/*
 * sc_direct.c — direct (bypass) address/port rules.
 * C port of direct_addr.pas, including its CIDR range test.
 */
#include "sc_direct.h"
#include "sc_net.h"
#include "sc_log.h"

#include <string.h>
#include <stdlib.h>

void sc_direct_init(sc_direct *d)
{
    if (d)
        memset(d, 0, sizeof(*d));
}

/* Host-order netmask for a /bits prefix (bits in 0..32). Note: the original
 * direct_addr.pas computed (1 shl bits) - 1 on the network-order value, which is
 * only a correct prefix mask for /8, /16 and /24; this is the real CIDR mask. */
static uint32_t prefix_mask(unsigned bits)
{
    if (bits == 0)
        return 0;
    if (bits >= 32)
        return 0xFFFFFFFFu;
    return 0xFFFFFFFFu << (32 - bits);
}

int sc_direct_add_addr(sc_direct *d, const char *spec)
{
    char tmp[64];
    char *slash;
    uint32_t ip_net;

    if (!d || !spec)
        return -1;
    if (d->addr_count >= SC_MAX_DIRECT_ADDR)
        return -1;

    strncpy(tmp, spec, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';

    slash = strchr(tmp, '/');
    if (slash) {
        char *endp;
        long bits;
        *slash = '\0';
        ip_net = inet_addr(tmp);
        if (ip_net == INADDR_NONE)
            return -1;
        bits = strtol(slash + 1, &endp, 10);
        if (endp == slash + 1 || *endp != '\0' || bits < 0 || bits > 32)
            return -1;
        d->addr[d->addr_count].addr_net = ip_net;
        d->addr[d->addr_count].mask_net = htonl(prefix_mask((unsigned)bits));
    } else {
        ip_net = inet_addr(tmp);
        if (ip_net == INADDR_NONE)
            return -1;
        d->addr[d->addr_count].addr_net = ip_net;
        d->addr[d->addr_count].mask_net = 0xFFFFFFFFu; /* exact host */
    }
    d->addr_count++;
    return 0;
}

int sc_direct_add_port(sc_direct *d, uint16_t port_host)
{
    if (!d || d->port_count >= SC_MAX_DIRECT_PORT)
        return -1;
    d->port[d->port_count++] = port_host;
    return 0;
}

int sc_direct_is_addr(const sc_direct *d, uint32_t addr_net)
{
    int i;
    uint32_t h = ntohl(addr_net);

    /* Null address and 127/8 are always direct (direct_addr.pas). */
    if (addr_net == 0 || (h >> 24) == 0x7F)
        return 1;

    if (!d)
        return 0;

    for (i = 0; i < d->addr_count; ++i) {
        uint32_t base = ntohl(d->addr[i].addr_net);
        uint32_t mask = ntohl(d->addr[i].mask_net);
        if ((h & mask) == (base & mask))
            return 1;
    }
    return 0;
}

int sc_direct_is_port(const sc_direct *d, uint16_t port_net)
{
    int i;
    uint16_t p = ntohs(port_net);
    if (!d)
        return 0;
    for (i = 0; i < d->port_count; ++i)
        if (d->port[i] == p)
            return 1;
    return 0;
}
