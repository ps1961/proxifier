/*
 * sc_dns.c — pseudo-DNS mapping. C port of inject/dns.pas (TAllocatedHosts).
 */
#include "sc_dns.h"
#include "sc_log.h"

#include <windows.h>
#include <string.h>
#include <stdlib.h>

#define SC_DNS_MAX 4096

typedef struct {
    char    *host;      /* owned copy of the name   */
    uint32_t addr_net;  /* assigned pseudo address  */
} sc_dns_entry;

static CRITICAL_SECTION g_cs;
static sc_dns_entry     g_tab[SC_DNS_MAX];
static int              g_count = 0;
static int              g_ready = 0;
static char             g_localhost[256];

/* A reusable HOSTENT returned by sc_dns_gethostbyname. Winsock lets the
 * returned pointer be per-thread/static; the original also used one buffer. */
static struct hostent   g_he;
static uint32_t         g_he_addr;
static uint32_t        *g_he_addr_list[2];
static char            *g_he_aliases[1];

void sc_dns_init(void)
{
    InitializeCriticalSection(&g_cs);
    g_count = 0;
    g_ready = 1;
    g_localhost[0] = '\0';
    gethostname(g_localhost, (int)sizeof(g_localhost));
}

void sc_dns_fini(void)
{
    int i;
    if (!g_ready)
        return;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < g_count; ++i)
        free(g_tab[i].host);
    g_count = 0;
    LeaveCriticalSection(&g_cs);
    DeleteCriticalSection(&g_cs);
    g_ready = 0;
}

static int find_by_host(const char *host)
{
    int i;
    for (i = 0; i < g_count; ++i)
        if (g_tab[i].host && _stricmp(g_tab[i].host, host) == 0)
            return i;
    return -1;
}

static int find_by_addr(uint32_t addr_net)
{
    int i;
    for (i = 0; i < g_count; ++i)
        if (g_tab[i].addr_net == addr_net)
            return i;
    return -1;
}

uint32_t sc_dns_resolve(const char *host)
{
    uint32_t addr_net;
    int i;

    if (!host || !host[0])
        return 0;

    EnterCriticalSection(&g_cs);

    if (g_localhost[0] && _stricmp(host, g_localhost) == 0) {
        LeaveCriticalSection(&g_cs);
        return inet_addr("127.0.0.1");
    }

    i = find_by_host(host);
    if (i < 0 && g_count < SC_DNS_MAX) {
        /* idx -> 0.0.hi.lo, stored in network order (see dns.pas). */
        uint32_t idx = (uint32_t)(g_count + 1);
        uint32_t host_order = (((idx >> 8) & 0xFF) << 8) | (idx & 0xFF);
        addr_net = htonl(host_order);

        g_tab[g_count].host = _strdup(host);
        g_tab[g_count].addr_net = addr_net;
        i = g_count;
        g_count++;
        sc_log(SC_LOG_CONN, "pseudo-DNS: %s -> pseudo #%u", host, idx);
    }

    addr_net = (i >= 0) ? g_tab[i].addr_net : 0;
    LeaveCriticalSection(&g_cs);
    return addr_net;
}

int sc_dns_is_pseudo(uint32_t s_addr_net)
{
    /* Pseudo addresses have the two low (first-octet) bytes zero: 0.0.x.y.
     * This matches dns.pas IsPseudoAddr: (ip and $FFFF) = 0. */
    return (s_addr_net & 0xFFFFu) == 0;
}

const char *sc_dns_find(uint32_t s_addr_net)
{
    const char *res = NULL;
    int i;

    /* 127.x -> local host name, as in TAllocatedHosts.findhost. */
    if ((s_addr_net & 0xFF) == 0x7F)
        return g_localhost;

    EnterCriticalSection(&g_cs);
    i = find_by_addr(s_addr_net);
    if (i >= 0)
        res = g_tab[i].host;
    LeaveCriticalSection(&g_cs);
    return res;
}

static int is_ip_literal(const char *s)
{
    if (!s)
        return 0;
    for (; *s; ++s)
        if (!((*s >= '0' && *s <= '9') || *s == '.'))
            return 0;
    return 1;
}

struct hostent *sc_dns_gethostbyname(const char *host)
{
    if (!host)
        return NULL;

    EnterCriticalSection(&g_cs);
    g_he_addr        = sc_dns_resolve(host);
    g_he_addr_list[0] = &g_he_addr;
    g_he_addr_list[1] = NULL;
    g_he_aliases[0]   = NULL;

    memset(&g_he, 0, sizeof(g_he));
    g_he.h_name      = (char *)host;
    g_he.h_aliases   = g_he_aliases;
    g_he.h_addrtype  = AF_INET;
    g_he.h_length    = (short)sizeof(uint32_t);
    g_he.h_addr_list = (char **)g_he_addr_list;
    LeaveCriticalSection(&g_cs);

    return &g_he;
}

int sc_dns_getaddrinfo(const char *node, const char *service,
                       const struct addrinfo *hints, struct addrinfo **res)
{
    struct addrinfo *ai;
    struct sockaddr_in *sa;
    uint16_t port = 0;
    (void)hints;

    if (!res || !node)
        return WSAHOST_NOT_FOUND;

    ai = (struct addrinfo *)calloc(1, sizeof(*ai));
    sa = (struct sockaddr_in *)calloc(1, sizeof(*sa));
    if (!ai || !sa) {
        free(ai); free(sa);
        return WSA_NOT_ENOUGH_MEMORY;
    }

    sa->sin_family = AF_INET;

    if (!is_ip_literal(node)) {
        sa->sin_addr.s_addr = sc_dns_resolve(node);
    } else {
        uint32_t a = inet_addr(node);
        const char *name = sc_dns_find(a);
        if (!name) { free(ai); free(sa); return WSAHOST_NOT_FOUND; }
        sa->sin_addr.s_addr = a;
    }

    if (service && service[0])
        port = (uint16_t)atoi(service);
    sa->sin_port = htons(port);

    ai->ai_family   = AF_INET;
    ai->ai_socktype = SOCK_STREAM;
    ai->ai_protocol = IPPROTO_TCP;
    ai->ai_addrlen  = sizeof(*sa);
    ai->ai_addr     = (struct sockaddr *)sa;
    ai->ai_next     = NULL;

    *res = ai;
    return 0;
}

void sc_dns_freeaddrinfo(struct addrinfo *ai)
{
    while (ai) {
        struct addrinfo *nx = ai->ai_next;
        free(ai->ai_addr);
        free(ai->ai_canonname);
        free(ai);
        ai = nx;
    }
}
