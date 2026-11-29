/*
 * sc_iathook.h — Import Address Table (IAT) hooking.
 *
 * C port of inject/hook.pas (ReplaceIATEntryInOneMod / ReplaceIATEntryInAllMods
 * / InstallHook), modern path only (no Win9x "cheater mode").
 *
 * This is standard, documented IAT patching: for every loaded module we find
 * the import thunk that resolves to a given function and overwrite it with our
 * replacement, after adjusting page protection. It is the same technique used
 * by Microsoft Detours, profilers and debuggers.
 *
 * Windows-only; works for both 32- and 64-bit images (uses the SDK
 * IMAGE_THUNK_DATA, which maps to the right width).
 */
#ifndef SC_IATHOOK_H
#define SC_IATHOOK_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Resolve func_name in module_name to its real entry point, then across every
 * currently-loaded module replace IAT references to it with new_fn.
 * Returns the resolved original entry point (for later call-through), or NULL
 * if the function could not be found. *out_hooks (optional) gets the count. */
void *sc_iat_install(const char *module_name, const char *func_name,
                     void *new_fn, int *out_hooks);

/* Replace, in one module, IAT entries equal to orig_fn with new_fn.
 * Returns the number of thunks patched. */
int sc_iat_hook_one_module(const char *callee_module, void *orig_fn,
                           void *new_fn, HMODULE caller);

/* Replace across all loaded modules. Returns total thunks patched. */
int sc_iat_hook_all_modules(const char *callee_module, void *orig_fn,
                            void *new_fn);

#ifdef __cplusplus
}
#endif

#endif /* SC_IATHOOK_H */
