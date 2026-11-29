/*
 * sc_iathook.c — IAT hooking. C port of inject/hook.pas (modern NT path).
 */
#include "sc_iathook.h"
#include "sc_log.h"

#include <tlhelp32.h>
#include <dbghelp.h>   /* ImageDirectoryEntryToData */
#include <string.h>

/* Our own module handle, so we never patch ourselves. */
static HMODULE self_module(void)
{
    static HMODULE h = NULL;
    if (!h)
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)(void *)&self_module, &h);
    return h;
}

int sc_iat_hook_one_module(const char *callee_module, void *orig_fn,
                           void *new_fn, HMODULE caller)
{
    PIMAGE_IMPORT_DESCRIPTOR imp;
    ULONG size = 0;
    int patched = 0;

    if (!caller || !orig_fn || !new_fn)
        return 0;

    imp = (PIMAGE_IMPORT_DESCRIPTOR)ImageDirectoryEntryToData(
              (PVOID)caller, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &size);
    if (!imp)
        return 0;

    for (; imp->Name; ++imp) {
        const char *mod = (const char *)((BYTE *)caller + imp->Name);
        PIMAGE_THUNK_DATA thunk;

        if (_stricmp(mod, callee_module) != 0)
            continue;

        thunk = (PIMAGE_THUNK_DATA)((BYTE *)caller + imp->FirstThunk);
        for (; thunk->u1.Function; ++thunk) {
            void **ppfn = (void **)&thunk->u1.Function;
            MEMORY_BASIC_INFORMATION mbi;
            DWORD old_prot;

            if (*ppfn != orig_fn)
                continue;

            if (!VirtualQuery(ppfn, &mbi, sizeof(mbi)))
                continue;
            if (!VirtualProtect(mbi.BaseAddress, mbi.RegionSize,
                                PAGE_READWRITE, &mbi.Protect)) {
                /* Fall back to WriteProcessMemory, as hook.pas does. */
                SIZE_T wrote = 0;
                if (WriteProcessMemory(GetCurrentProcess(), ppfn, &new_fn,
                                       sizeof(new_fn), &wrote)
                    && wrote == sizeof(new_fn))
                    patched++;
                continue;
            }

            *ppfn = new_fn;
            VirtualProtect(mbi.BaseAddress, mbi.RegionSize, mbi.Protect, &old_prot);
            patched++;
        }
    }
    return patched;
}

int sc_iat_hook_all_modules(const char *callee_module, void *orig_fn,
                            void *new_fn)
{
    HANDLE snap;
    MODULEENTRY32 me;
    HMODULE me_self = self_module();
    int total = 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);

    if (Module32First(snap, &me)) {
        do {
            if (me.hModule == me_self)
                continue;
            total += sc_iat_hook_one_module(callee_module, orig_fn, new_fn,
                                            me.hModule);
        } while (Module32Next(snap, &me));
    }

    CloseHandle(snap);
    return total;
}

void *sc_iat_install(const char *module_name, const char *func_name,
                     void *new_fn, int *out_hooks)
{
    HMODULE hmod;
    void   *orig;
    int     hooks;

    if (out_hooks)
        *out_hooks = 0;

    hmod = GetModuleHandleA(module_name);
    if (!hmod) {
        sc_log(SC_LOG_INJ, "IAT: module %s not mapped", module_name);
        return NULL;
    }
    orig = (void *)GetProcAddress(hmod, func_name);
    if (!orig) {
        sc_log(SC_LOG_WARN, "IAT: %s not found in %s", func_name, module_name);
        return NULL;
    }
    if (orig == new_fn) {
        sc_log(SC_LOG_INJ, "IAT: %s already hooked", func_name);
        return orig;
    }

    hooks = sc_iat_hook_all_modules(module_name, orig, new_fn);
    if (out_hooks)
        *out_hooks = hooks;
    if (hooks > 0)
        sc_log(SC_LOG_INJ, "IAT: %d hook(s) placed for %s", hooks, func_name);
    return orig;
}
