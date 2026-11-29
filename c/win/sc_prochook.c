/*
 * sc_prochook.c — CreateProcess hooks. Port of Hook_CreateProcessA/W.
 */
#include "sc_prochook.h"
#include "sc_iathook.h"
#include "sc_injectproc.h"
#include "sc_log.h"

#include <windows.h>
#include <string.h>

#define K32 "kernel32.dll"

typedef BOOL (WINAPI *pfn_cpA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
                               LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                               LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
typedef BOOL (WINAPI *pfn_cpW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                               LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                               LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);

static pfn_cpA orig_cpA;
static pfn_cpW orig_cpW;
static int     g_installed;
static char    g_self_dll[MAX_PATH];

/* Inject our DLL into a freshly-created (suspended) child, then resume it
 * unless the caller wanted it left suspended. Shared by the A and W paths. */
static void after_create(LPPROCESS_INFORMATION pi, BOOL caller_suspended)
{
    if (g_self_dll[0]) {
        if (sc_inject_into_process(pi->hProcess, g_self_dll) == 0)
            sc_log(SC_LOG_INJ, "injected into child pid %lu",
                   (unsigned long)pi->dwProcessId);
        else
            /* Injection can legitimately fail (e.g. a different-bitness child).
             * Do not break the application: let it run unproxified. */
            sc_log(SC_LOG_WARN, "could not inject into child pid %lu "
                   "(wrong bitness?) — running direct",
                   (unsigned long)pi->dwProcessId);
    }

    if (!caller_suspended)
        ResumeThread(pi->hThread);
}

static BOOL WINAPI Hook_CreateProcessA(
    LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
    BOOL inherit, DWORD flags, LPVOID env, LPCSTR cwd,
    LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi)
{
    BOOL caller_suspended = (flags & CREATE_SUSPENDED) != 0;
    BOOL ok;

    ok = orig_cpA(app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED,
                  env, cwd, si, pi);
    sc_log(SC_LOG_INJ, "CreateProcessA(%s) = %d",
           app ? app : (cmd ? cmd : "?"), (int)ok);
    if (ok)
        after_create(pi, caller_suspended);
    return ok;
}

static BOOL WINAPI Hook_CreateProcessW(
    LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
    BOOL inherit, DWORD flags, LPVOID env, LPCWSTR cwd,
    LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi)
{
    BOOL caller_suspended = (flags & CREATE_SUSPENDED) != 0;
    BOOL ok;

    ok = orig_cpW(app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED,
                  env, cwd, si, pi);
    sc_log(SC_LOG_INJ, "CreateProcessW = %d", (int)ok);
    if (ok)
        after_create(pi, caller_suspended);
    return ok;
}

int sc_prochook_install(void)
{
    int n;

    if (g_installed)
        return 0;

    g_self_dll[0] = '\0';
    if (sc_self_module_path(g_self_dll, sizeof(g_self_dll)) != 0) {
        sc_log(SC_LOG_WARN, "prochook: cannot determine own DLL path; "
                            "child processes will not be captured");
        /* We still install the hooks (harmless) but injection is a no-op. */
    }

    orig_cpA = (pfn_cpA)sc_iat_install(K32, "CreateProcessA", (void *)Hook_CreateProcessA, &n);
    orig_cpW = (pfn_cpW)sc_iat_install(K32, "CreateProcessW", (void *)Hook_CreateProcessW, &n);

    if (!orig_cpA && !orig_cpW) {
        sc_log(SC_LOG_WARN, "prochook: failed to hook CreateProcess");
        return -1;
    }

    g_installed = 1;
    sc_log(SC_LOG_INJ, "CreateProcess hooks installed");
    return 0;
}

void sc_prochook_remove(void)
{
    if (!g_installed)
        return;
    if (orig_cpA)
        sc_iat_hook_all_modules(K32, (void *)Hook_CreateProcessA, (void *)orig_cpA);
    if (orig_cpW)
        sc_iat_hook_all_modules(K32, (void *)Hook_CreateProcessW, (void *)orig_cpW);
    g_installed = 0;
    sc_log(SC_LOG_INJ, "CreateProcess hooks removed");
}
