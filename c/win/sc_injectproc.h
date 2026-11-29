/*
 * sc_injectproc.h — load a DLL into another process.
 *
 * Shared by the launcher (sockcap.exe) and the CreateProcess hook inside
 * inject.dll, which injects the same DLL into child processes so they are
 * proxified too. Classic VirtualAllocEx + CreateRemoteThread(LoadLibraryA).
 *
 * Windows-only.
 */
#ifndef SC_INJECTPROC_H
#define SC_INJECTPROC_H

#include <windows.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Inject dll_path into hProcess (which may be suspended). Returns 0 on
 * success, -1 on failure. Does not exit or terminate the target. */
int sc_inject_into_process(HANDLE hProcess, const char *dll_path);

/* Full path of the module that contains this function's code — i.e. the path
 * of inject.dll when called from the injected DLL. Returns 0 on success. */
int sc_self_module_path(char *out, size_t outlen);

#ifdef __cplusplus
}
#endif

#endif /* SC_INJECTPROC_H */
