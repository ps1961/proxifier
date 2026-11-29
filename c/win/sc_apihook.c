/*
 * sc_apihook.c — LoadLibrary* / GetProcAddress hooks (portable EAT-hook stand-in).
 */
#include "sc_wshook.h"   /* pulls winsock2.h before windows.h */
#include "sc_apihook.h"
#include "sc_iathook.h"
#include "sc_log.h"

#include <windows.h>

#define K32 "kernel32.dll"

typedef HMODULE (WINAPI *pfn_llA)(LPCSTR);
typedef HMODULE (WINAPI *pfn_llW)(LPCWSTR);
typedef HMODULE (WINAPI *pfn_llExA)(LPCSTR, HANDLE, DWORD);
typedef HMODULE (WINAPI *pfn_llExW)(LPCWSTR, HANDLE, DWORD);
typedef FARPROC (WINAPI *pfn_gpa)(HMODULE, LPCSTR);

static pfn_llA   orig_llA;
static pfn_llW   orig_llW;
static pfn_llExA orig_llExA;
static pfn_llExW orig_llExW;
static pfn_gpa   orig_gpa;
static int       g_installed;

/* After any successful load, re-apply our hooks so the freshly mapped module
 * (which may import WinSock) gets patched. */
static void after_load(HMODULE h)
{
    if (h)
        sc_wshook_refresh();
}

static HMODULE WINAPI Hook_LoadLibraryA(LPCSTR name)
{
    HMODULE h = orig_llA(name);
    after_load(h);
    return h;
}
static HMODULE WINAPI Hook_LoadLibraryW(LPCWSTR name)
{
    HMODULE h = orig_llW(name);
    after_load(h);
    return h;
}
static HMODULE WINAPI Hook_LoadLibraryExA(LPCSTR name, HANDLE f, DWORD fl)
{
    HMODULE h = orig_llExA(name, f, fl);
    after_load(h);
    return h;
}
static HMODULE WINAPI Hook_LoadLibraryExW(LPCWSTR name, HANDLE f, DWORD fl)
{
    HMODULE h = orig_llExW(name, f, fl);
    after_load(h);
    return h;
}

static FARPROC WINAPI Hook_GetProcAddress(HMODULE mod, LPCSTR name)
{
    FARPROC real = orig_gpa(mod, name);
    void   *hook;

    /* Only named (non-ordinal) lookups can match a WinSock function. */
    if (real && ((ULONG_PTR)name >> 16) != 0) {
        hook = sc_wshook_lookup((void *)real);
        if (hook)
            return (FARPROC)hook;
    }
    return real;
}

int sc_apihook_install(void)
{
    int n;
    if (g_installed)
        return 0;

    orig_llA   = (pfn_llA)   sc_iat_install(K32, "LoadLibraryA",   (void *)Hook_LoadLibraryA,   &n);
    orig_llW   = (pfn_llW)   sc_iat_install(K32, "LoadLibraryW",   (void *)Hook_LoadLibraryW,   &n);
    orig_llExA = (pfn_llExA) sc_iat_install(K32, "LoadLibraryExA", (void *)Hook_LoadLibraryExA, &n);
    orig_llExW = (pfn_llExW) sc_iat_install(K32, "LoadLibraryExW", (void *)Hook_LoadLibraryExW, &n);
    orig_gpa   = (pfn_gpa)   sc_iat_install(K32, "GetProcAddress", (void *)Hook_GetProcAddress, &n);

    g_installed = 1;
    sc_log(SC_LOG_INJ, "LoadLibrary/GetProcAddress hooks installed");
    return 0;
}

void sc_apihook_remove(void)
{
    if (!g_installed)
        return;
    if (orig_llA)   sc_iat_hook_all_modules(K32, (void *)Hook_LoadLibraryA,   (void *)orig_llA);
    if (orig_llW)   sc_iat_hook_all_modules(K32, (void *)Hook_LoadLibraryW,   (void *)orig_llW);
    if (orig_llExA) sc_iat_hook_all_modules(K32, (void *)Hook_LoadLibraryExA, (void *)orig_llExA);
    if (orig_llExW) sc_iat_hook_all_modules(K32, (void *)Hook_LoadLibraryExW, (void *)orig_llExW);
    if (orig_gpa)   sc_iat_hook_all_modules(K32, (void *)Hook_GetProcAddress, (void *)orig_gpa);
    g_installed = 0;
    sc_log(SC_LOG_INJ, "LoadLibrary/GetProcAddress hooks removed");
}
