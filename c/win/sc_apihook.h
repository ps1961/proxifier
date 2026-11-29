/*
 * sc_apihook.h — dynamic-resolution hooks (LoadLibrary* / GetProcAddress).
 *
 * Portable replacement for the inline EAT trampoline of export_hook.pas. Its
 * purpose there was to keep interception working for late-bound and packed
 * programs that resolve WinSock dynamically. We achieve the same by IAT-hooking
 * kernel32's  LoadLibrary* and GetProcAddress:
 *   - after a new module loads, we re-patch IATs so it is hooked too;
 *   - GetProcAddress("connect", ...) hands back our hook instead of the real
 *     entry point.
 * This works identically on x86 and x64 (no opcode-level patching).
 *
 * Windows-only.
 */
#ifndef SC_APIHOOK_H
#define SC_APIHOOK_H

#ifdef __cplusplus
extern "C" {
#endif

int  sc_apihook_install(void);
void sc_apihook_remove(void);

#ifdef __cplusplus
}
#endif

#endif /* SC_APIHOOK_H */
