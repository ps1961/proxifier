/*
 * sc_connmgr.h — per-socket connection state for asynchronous connect.
 *
 * C port of the role played by Proxy.pas (TProxyItem/TProxyArray): each
 * intercepted socket that is connecting through the chain gets a worker thread
 * so a non-blocking / WSAAsyncSelect client is not blocked, and an FD_CONNECT
 * notification is posted to its window when the chain is established.
 *
 * Windows-only.
 */
#ifndef SC_CONNMGR_H
#define SC_CONNMGR_H

#include <winsock2.h>
#include <windows.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { SC_CS_CONNECTING = 0, SC_CS_ESTABLISHED = 1, SC_CS_ERROR = 2 };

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
} sc_conn;

void      sc_conn_init(void);
void      sc_conn_fini(void);

/* Create/find/remove per-socket records. */
sc_conn  *sc_conn_add(SOCKET s);
sc_conn  *sc_conn_get(SOCKET s);
void      sc_conn_del(SOCKET s);     /* cancels any worker, then forgets s */

/* Record a WSAAsyncSelect request (so connect runs async & posts FD_CONNECT). */
void      sc_conn_set_async(SOCKET s, HWND hwnd, UINT msg, long events);

/* Kick off the background chain handshake for an async socket. */
int       sc_conn_start_async(sc_conn *c);

/* True while the socket's chain handshake has not finished. */
int       sc_conn_is_connecting(SOCKET s);

#ifdef __cplusplus
}
#endif

#endif /* SC_CONNMGR_H */
