/*
 * sc_connmgr.h — per-socket state for the hook layer.
 *
 * C port of the role played by Proxy.pas (TProxyItem/TProxyArray). For each
 * intercepted socket it keeps:
 *   - TCP: the asynchronous-connect worker (so a non-blocking / WSAAsyncSelect
 *     client is not blocked) and the FD_CONNECT notification target;
 *   - UDP: the SOCKS5 UDP association and the default destination of a
 *     "connected" UDP socket.
 *
 * Windows-only.
 */
#ifndef SC_CONNMGR_H
#define SC_CONNMGR_H

#include <winsock2.h>
#include <windows.h>
#include <stdint.h>

#include "sc_udp.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A fresh record is ESTABLISHED (neutral): only a running asynchronous chain
 * handshake is CONNECTING, which is what makes select() hide the socket. */
enum { SC_CS_CONNECTING = 0, SC_CS_ESTABLISHED = 1, SC_CS_ERROR = 2 };

/* SOCKS5 UDP state of one application UDP socket. */
typedef struct sc_udp_state {
    sc_udp   sess;               /* association (valid when open)          */
    int      open;               /* association established                */
    int      connected;          /* connect() recorded a default dest      */
    char     dest_host[SC_MAX_HOST];
    uint16_t dest_port;          /* host order */
} sc_udp_state;

typedef struct sc_conn {
    SOCKET        s;
    HANDLE        thread;
    volatile LONG state;        /* SC_CS_*                              */

    int           async;        /* client asked for FD_CONNECT via WSAAsyncSelect */
    HWND          hwnd;
    UINT          msg;
    long          events;

    char          host[256];
    uint16_t      port;         /* host order */
    int           in_use;

    sc_udp_state *udp;          /* NULL for TCP sockets                  */
} sc_conn;

void      sc_conn_init(void);
void      sc_conn_fini(void);

/* Create/find/remove per-socket records. */
sc_conn  *sc_conn_add(SOCKET s);
sc_conn  *sc_conn_get(SOCKET s);
void      sc_conn_del(SOCKET s);     /* cancels any worker, frees UDP state, forgets s */

/* Record a WSAAsyncSelect request (so connect runs async & posts FD_CONNECT). */
void      sc_conn_set_async(SOCKET s, HWND hwnd, UINT msg, long events);

/* Kick off the background chain handshake for an async socket. */
int       sc_conn_start_async(sc_conn *c);

/* True while the socket's chain handshake has not finished. */
int       sc_conn_is_connecting(SOCKET s);

/* UDP state: get returns NULL if the socket has none; ensure creates it. */
sc_udp_state *sc_conn_udp_get(SOCKET s);
sc_udp_state *sc_conn_udp_ensure(SOCKET s);

/* Cheap "does any socket have UDP state?" so TCP-heavy send()/recv() hooks can
 * skip the table lookup entirely in the common case. */
int       sc_conn_udp_any(void);

#ifdef __cplusplus
}
#endif

#endif /* SC_CONNMGR_H */
