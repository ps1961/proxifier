/*
 * sc_connmgr.c — per-socket state + async connect worker.
 * C port of the TProxyItem/TProxyArray role from Proxy.pas.
 */
#include "sc_connmgr.h"
#include "sc_wshook.h"   /* sc_g_cfg */
#include "sc_proxy.h"
#include "sc_log.h"

#include <stdlib.h>
#include <string.h>

#define SC_CONN_MAX 1024

static CRITICAL_SECTION g_cs;
static sc_conn          g_tab[SC_CONN_MAX];
static int              g_ready = 0;
static volatile LONG    g_udp_count = 0;

void sc_conn_init(void)
{
    InitializeCriticalSection(&g_cs);
    memset(g_tab, 0, sizeof(g_tab));
    g_udp_count = 0;
    g_ready = 1;
}

static void free_udp(sc_udp_state *u)
{
    if (!u)
        return;
    if (u->open)
        sc_udp_close(&u->sess);      /* closes the control conn only: the app owns the UDP socket */
    free(u);
    InterlockedDecrement(&g_udp_count);
}

void sc_conn_fini(void)
{
    int i;
    if (!g_ready)
        return;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < SC_CONN_MAX; ++i) {
        if (!g_tab[i].in_use)
            continue;
        if (g_tab[i].thread)
            CloseHandle(g_tab[i].thread);
        free_udp(g_tab[i].udp);
    }
    memset(g_tab, 0, sizeof(g_tab));
    LeaveCriticalSection(&g_cs);
    DeleteCriticalSection(&g_cs);
    g_ready = 0;
}

static sc_conn *find_locked(SOCKET s)
{
    int i;
    for (i = 0; i < SC_CONN_MAX; ++i)
        if (g_tab[i].in_use && g_tab[i].s == s)
            return &g_tab[i];
    return NULL;
}

/* Find or create the record for s. Caller holds g_cs. */
static sc_conn *get_or_add_locked(SOCKET s)
{
    sc_conn *c = find_locked(s);
    int i;

    if (c)
        return c;
    for (i = 0; i < SC_CONN_MAX; ++i) {
        if (!g_tab[i].in_use) {
            memset(&g_tab[i], 0, sizeof(g_tab[i]));
            g_tab[i].in_use = 1;
            g_tab[i].s = s;
            g_tab[i].state = SC_CS_ESTABLISHED;   /* neutral until a handshake runs */
            return &g_tab[i];
        }
    }
    return NULL;
}

sc_conn *sc_conn_add(SOCKET s)
{
    sc_conn *c;
    EnterCriticalSection(&g_cs);
    c = get_or_add_locked(s);
    LeaveCriticalSection(&g_cs);
    if (!c)
        sc_log(SC_LOG_WARN, "connmgr: table full");
    return c;
}

sc_conn *sc_conn_get(SOCKET s)
{
    sc_conn *c;
    EnterCriticalSection(&g_cs);
    c = find_locked(s);
    LeaveCriticalSection(&g_cs);
    return c;
}

void sc_conn_del(SOCKET s)
{
    sc_conn *c;
    HANDLE th = NULL;
    sc_udp_state *udp = NULL;

    EnterCriticalSection(&g_cs);
    c = find_locked(s);
    if (c) {
        th  = c->thread;
        udp = c->udp;
        c->in_use = 0;
        c->thread = NULL;
        c->udp = NULL;
    }
    LeaveCriticalSection(&g_cs);

    free_udp(udp);

    /* Wait for any worker outside the lock so it can finish touching state. */
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

void sc_conn_set_async(SOCKET s, HWND hwnd, UINT msg, long events)
{
    sc_conn *c;
    EnterCriticalSection(&g_cs);
    c = get_or_add_locked(s);
    if (c) {
        c->hwnd   = hwnd;
        c->msg    = msg;
        c->events = events;
        if (events & FD_CONNECT)
            c->async = 1;
    }
    LeaveCriticalSection(&g_cs);
}

int sc_conn_is_connecting(SOCKET s)
{
    sc_conn *c = sc_conn_get(s);
    return c && c->state == SC_CS_CONNECTING;
}

/* ------------------------------------------------------------------- UDP */

sc_udp_state *sc_conn_udp_get(SOCKET s)
{
    sc_udp_state *u = NULL;
    sc_conn *c;

    if (!g_udp_count)
        return NULL;
    EnterCriticalSection(&g_cs);
    c = find_locked(s);
    if (c)
        u = c->udp;
    LeaveCriticalSection(&g_cs);
    return u;
}

sc_udp_state *sc_conn_udp_ensure(SOCKET s)
{
    sc_udp_state *u = NULL;
    sc_conn *c;

    EnterCriticalSection(&g_cs);
    c = get_or_add_locked(s);
    if (c) {
        if (!c->udp) {
            c->udp = (sc_udp_state *)calloc(1, sizeof(sc_udp_state));
            if (c->udp) {
                c->udp->sess.ctrl = SC_INVALID_SOCKET;
                c->udp->sess.udp  = SC_INVALID_SOCKET;
                InterlockedIncrement(&g_udp_count);
            }
        }
        u = c->udp;
    }
    LeaveCriticalSection(&g_cs);
    return u;
}

int sc_conn_udp_any(void)
{
    return g_udp_count != 0;
}

/* -------------------------------------------------------- async TCP worker */

static DWORD WINAPI worker(LPVOID arg)
{
    sc_conn *c = (sc_conn *)arg;
    int rc;

    rc = sc_chain_attach(&sc_g_cfg.chain, c->s, c->host, c->port,
                         sc_g_cfg.timeout_ms);

    InterlockedExchange(&c->state, rc == 0 ? SC_CS_ESTABLISHED : SC_CS_ERROR);

    /* Notify the client window, mirroring TProxyItem.FireEvent. */
    if (c->async && c->hwnd) {
        if (rc == 0) {
            if (c->events & FD_CONNECT)
                PostMessageA(c->hwnd, c->msg, (WPARAM)c->s, MAKELONG(FD_CONNECT, 0));
            if (c->events & FD_WRITE)
                PostMessageA(c->hwnd, c->msg, (WPARAM)c->s, MAKELONG(FD_WRITE, 0));
        } else {
            PostMessageA(c->hwnd, c->msg, (WPARAM)c->s,
                         MAKELONG(FD_CONNECT, WSAECONNREFUSED));
        }
    }
    return 0;
}

int sc_conn_start_async(sc_conn *c)
{
    if (!c)
        return -1;
    c->thread = CreateThread(NULL, 0, worker, c, 0, NULL);
    if (!c->thread) {
        sc_log(SC_LOG_WARN, "connmgr: CreateThread failed");
        return -1;
    }
    return 0;
}
