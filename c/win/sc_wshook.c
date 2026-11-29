/*
 * sc_wshook.c — WinSock interception (connect + DNS). Port of ws_hook.pas.
 */
#include "sc_wshook.h"
#include "sc_iathook.h"
#include "sc_connmgr.h"
#include "sc_dns.h"
#include "sc_proxy.h"
#include "sc_net.h"
#include "sc_log.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <string.h>

#define WS2 "ws2_32.dll"
#define WS1 "wsock32.dll"

/* ---- saved originals (call-through) ------------------------------------ */
typedef int (WSAAPI *pfn_connect)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *pfn_wsaconnect)(SOCKET, const struct sockaddr *, int,
                                     LPWSABUF, LPWSABUF, LPQOS, LPQOS);
typedef struct hostent *(WSAAPI *pfn_gethostbyname)(const char *);
typedef int (WSAAPI *pfn_getaddrinfo)(const char *, const char *,
                                      const struct addrinfo *, struct addrinfo **);
typedef void (WSAAPI *pfn_freeaddrinfo)(struct addrinfo *);
typedef int (WSAAPI *pfn_wsaasyncselect)(SOCKET, HWND, u_int, long);
typedef int (WSAAPI *pfn_select)(int, fd_set *, fd_set *, fd_set *,
                                 const struct timeval *);
typedef int (WSAAPI *pfn_closesocket)(SOCKET);

static pfn_connect        orig_connect;
static pfn_gethostbyname  orig_gethostbyname;
static pfn_getaddrinfo    orig_getaddrinfo;
static pfn_freeaddrinfo   orig_freeaddrinfo;
static pfn_wsaasyncselect orig_wsaasyncselect;
static pfn_select         orig_select;
static pfn_closesocket    orig_closesocket;

static int g_installed = 0;

/* ---- the core redirect ------------------------------------------------- */

/* Returns 0 if proxied (fills host and port_host), 1 if direct, -1 if not ours. */
static int classify(const struct sockaddr *name, int namelen,
                    char *host, uint16_t *port_host)
{
    const struct sockaddr_in *sin = (const struct sockaddr_in *)name;
    uint32_t dst;

    if (!name || namelen < (int)sizeof(struct sockaddr_in)
        || sin->sin_family != AF_INET)
        return -1;

    dst = sin->sin_addr.s_addr;
    *port_host = ntohs(sin->sin_port);

    if (!sc_dns_is_pseudo(dst)
        && (sc_direct_is_addr(&sc_g_cfg.direct, dst)
            || sc_direct_is_port(&sc_g_cfg.direct, sin->sin_port)))
        return 1;

    if (sc_dns_is_pseudo(dst)) {
        const char *n = sc_dns_find(dst);
        if (!n)
            return -1;
        strncpy(host, n, 255);
        host[255] = '\0';
    } else {
        sc_ip_str(dst, host, 256);
    }
    return 0;
}

static int connect_via_chain(SOCKET s, const struct sockaddr *name, int namelen)
{
    char host[256];
    uint16_t port = 0;
    sc_conn *c;
    int cls = classify(name, namelen, host, &port);

    if (cls < 0)
        return orig_connect(s, name, namelen);  /* not AF_INET TCP */
    if (cls == 1) {
        sc_log(SC_LOG_CONN, "direct connect (bypass)");
        return orig_connect(s, name, namelen);
    }

    sc_log(SC_LOG_CONN, "intercepted connect -> %s:%u", host, port);

    /* If the client armed FD_CONNECT via WSAAsyncSelect, run the handshake on
     * a worker thread and return WSAEWOULDBLOCK now (async semantics). */
    c = sc_conn_get(s);
    if (c && c->async) {
        strncpy(c->host, host, sizeof(c->host) - 1);
        c->host[sizeof(c->host) - 1] = '\0';
        c->port  = port;
        c->state = SC_CS_CONNECTING;
        if (sc_conn_start_async(c) == 0) {
            WSASetLastError(WSAEWOULDBLOCK);
            return SOCKET_ERROR;
        }
        /* fall through to blocking on failure to spawn */
    }

    /* Blocking path: establish synchronously. */
    if (sc_chain_attach(&sc_g_cfg.chain, s, host, port,
                        sc_g_cfg.timeout_ms) != 0) {
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    return 0; /* app believes it connected straight to the destination */
}

/* ---- hook entry points ------------------------------------------------- */

static int WSAAPI Hook_connect(SOCKET s, const struct sockaddr *name, int namelen)
{
    return connect_via_chain(s, name, namelen);
}

static int WSAAPI Hook_WSAConnect(SOCKET s, const struct sockaddr *name,
                                  int namelen, LPWSABUF caller, LPWSABUF callee,
                                  LPQOS sqos, LPQOS gqos)
{
    (void)caller; (void)callee; (void)sqos; (void)gqos;
    return connect_via_chain(s, name, namelen);
}

static struct hostent *WSAAPI Hook_gethostbyname(const char *name)
{
    if (sc_g_cfg.resolve_dns == 0)                 /* local only */
        return orig_gethostbyname(name);
    if (sc_g_cfg.resolve_dns == 1) {               /* local, then pseudo */
        struct hostent *he = orig_gethostbyname(name);
        if (he)
            return he;
    }
    return sc_dns_gethostbyname(name);             /* remote (pseudo) */
}

static int WSAAPI Hook_getaddrinfo(const char *node, const char *service,
                                   const struct addrinfo *hints,
                                   struct addrinfo **res)
{
    if (sc_g_cfg.resolve_dns == 0)
        return orig_getaddrinfo(node, service, hints, res);
    if (sc_g_cfg.resolve_dns == 1) {
        int rc = orig_getaddrinfo(node, service, hints, res);
        if (rc == 0)
            return rc;
    }
    return sc_dns_getaddrinfo(node, service, hints, res);
}

static int WSAAPI Hook_WSAAsyncSelect(SOCKET s, HWND hWnd, u_int wMsg, long lEvent)
{
    /* Remember the request so our worker can post FD_CONNECT itself; let
     * WinSock manage the other events (we strip FD_CONNECT from it). */
    sc_conn_set_async(s, hWnd, wMsg, lEvent);
    return orig_wsaasyncselect(s, hWnd, wMsg, lEvent & ~FD_CONNECT);
}

static int WSAAPI Hook_select(int nfds, fd_set *rd, fd_set *wr, fd_set *ex,
                              const struct timeval *tv)
{
    /* Hide sockets whose chain handshake is still in progress, so the client
     * does not treat them as connected early (mirrors TProxyArray.SelectSockets). */
    fd_set *sets[2];
    int si, i;

    sets[0] = rd;
    sets[1] = wr;
    for (si = 0; si < 2; ++si) {
        fd_set *fs = sets[si];
        if (!fs)
            continue;
        for (i = (int)fs->fd_count - 1; i >= 0; --i) {
            SOCKET s = fs->fd_array[i];
            if (sc_conn_is_connecting(s)) {
                /* remove entry i by swapping with the last */
                fs->fd_array[i] = fs->fd_array[fs->fd_count - 1];
                fs->fd_count--;
            }
        }
    }
    return orig_select(nfds, rd, wr, ex, tv);
}

static int WSAAPI Hook_closesocket(SOCKET s)
{
    sc_conn_del(s);
    return orig_closesocket(s);
}

static void WSAAPI Hook_freeaddrinfo(struct addrinfo *ai)
{
    /* Our synthetic results are plain malloc'd; the OS ones are not. We only
     * ever hand back our own from Hook_getaddrinfo in remote mode, so free
     * them our way; in mixed mode an OS result may reach here, so prefer the
     * original when available. */
    if (orig_freeaddrinfo && sc_g_cfg.resolve_dns != 2)
        orig_freeaddrinfo(ai);
    else
        sc_dns_freeaddrinfo(ai);
}

/* ---- install / remove -------------------------------------------------- */

/* Table-driven so the same list serves install, remove, refresh (patch newly
 * loaded modules) and GetProcAddress redirection. */
typedef struct {
    const char *name;
    void       *newfn;
    void      **origslot;
} sc_hook_ent;

static const sc_hook_ent g_hooks[] = {
    { "connect",        (void *)Hook_connect,        (void **)&orig_connect        },
    { "WSAConnect",     (void *)Hook_WSAConnect,     NULL                          },
    { "gethostbyname",  (void *)Hook_gethostbyname,  (void **)&orig_gethostbyname  },
    { "getaddrinfo",    (void *)Hook_getaddrinfo,    (void **)&orig_getaddrinfo    },
    { "freeaddrinfo",   (void *)Hook_freeaddrinfo,   (void **)&orig_freeaddrinfo   },
    { "WSAAsyncSelect", (void *)Hook_WSAAsyncSelect, (void **)&orig_wsaasyncselect },
    { "select",         (void *)Hook_select,         (void **)&orig_select         },
    { "closesocket",    (void *)Hook_closesocket,    (void **)&orig_closesocket    },
};
#define G_HOOK_COUNT ((int)(sizeof(g_hooks) / sizeof(g_hooks[0])))

int sc_wshook_install(void)
{
    int i, n;

    if (g_installed)
        return 0;

    sc_conn_init();

    for (i = 0; i < G_HOOK_COUNT; ++i) {
        void *orig = sc_iat_install(WS2, g_hooks[i].name, g_hooks[i].newfn, &n);
        if (g_hooks[i].origslot)
            *g_hooks[i].origslot = orig;
    }

    if (!orig_connect) {
        sc_log(SC_LOG_WARN, "sc_wshook_install: failed to hook connect()");
        return -1;
    }

    g_installed = 1;
    sc_log(SC_LOG_INJ, "WinSock hooks installed");
    return 0;
}

/* Re-apply hooks across all modules — called after a new DLL is loaded so a
 * late-bound ws2_32 importer gets patched too (portable stand-in for EAT
 * hooking). Idempotent: already-patched thunks are skipped. */
void sc_wshook_refresh(void)
{
    int i, n;
    if (!g_installed)
        return;
    for (i = 0; i < G_HOOK_COUNT; ++i)
        sc_iat_install(WS2, g_hooks[i].name, g_hooks[i].newfn, &n);
}

/* If `orig` is one of the real functions we replaced, return our hook. Used by
 * the GetProcAddress hook so dynamic resolution hands back the hook. */
void *sc_wshook_lookup(void *orig)
{
    int i;
    if (!g_installed || !orig)
        return NULL;
    for (i = 0; i < G_HOOK_COUNT; ++i)
        if (g_hooks[i].origslot && *g_hooks[i].origslot == orig)
            return g_hooks[i].newfn;
    return NULL;
}

void sc_wshook_remove(void)
{
    int i;
    if (!g_installed)
        return;
    for (i = 0; i < G_HOOK_COUNT; ++i)
        if (g_hooks[i].origslot && *g_hooks[i].origslot)
            sc_iat_hook_all_modules(WS2, g_hooks[i].newfn, *g_hooks[i].origslot);

    sc_conn_fini();
    g_installed = 0;
    sc_log(SC_LOG_INJ, "WinSock hooks removed");
}
