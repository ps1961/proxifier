/*
 * sc_prochook.h — CreateProcess interception for child-process capture.
 *
 * C port of Hook_CreateProcessA/W from inject/hook_func.pas: a hooked
 * CreateProcess starts the child suspended, injects inject.dll into it, then
 * resumes it (unless the caller itself asked for a suspended start). The child
 * then installs its own hooks, so entire process trees get proxified.
 *
 * Windows-only.
 */
#ifndef SC_PROCHOOK_H
#define SC_PROCHOOK_H

#ifdef __cplusplus
extern "C" {
#endif

/* Install the CreateProcessA/W IAT hooks. Returns 0 on success. */
int  sc_prochook_install(void);

/* Restore the original entry points. */
void sc_prochook_remove(void);

#ifdef __cplusplus
}
#endif

#endif /* SC_PROCHOOK_H */
