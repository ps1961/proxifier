/*
 * sc_wshook.h — WinSock interception.
 *
 * C port of the connect/DNS parts of inject/ws_hook.pas. Installs IAT hooks for
 * connect / WSAConnect / gethostbyname / getaddrinfo so that outbound TCP from
 * the host process is routed through the configured proxy chain and names are
 * resolved remotely.
 *
 * Scope note: this is the blocking-connect path (covers the large majority of
 * clients). The original's asynchronous WSAAsyncSelect/overlapped integration
 * and per-socket worker threads are a later phase.
 *
 * Windows-only.
 */
#ifndef SC_WSHOOK_H
#define SC_WSHOOK_H

#include "sc_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Global configuration used by the hooks (defined in sc_inject.c). */
extern sc_config sc_g_cfg;

/* Capture originals and patch every module's IAT. Returns 0 on success. */
int  sc_wshook_install(void);

/* Best-effort restore of the original entry points. */
void sc_wshook_remove(void);

/* Re-apply hooks across all modules (after a new DLL is loaded). */
void sc_wshook_refresh(void);

/* Map a real WinSock entry point to our hook, or NULL. For GetProcAddress. */
void *sc_wshook_lookup(void *orig);

#ifdef __cplusplus
}
#endif

#endif /* SC_WSHOOK_H */
