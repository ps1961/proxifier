/*
 * sc_injectproc.c — load a DLL into another process (shared injector).
 */
#include "sc_injectproc.h"

#include <stdint.h>
#include <string.h>

int sc_self_module_path(char *out, size_t outlen)
{
    HMODULE h = NULL;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCSTR)(void *)&sc_self_module_path, &h))
        return -1;
    if (GetModuleFileNameA(h, out, (DWORD)outlen) == 0)
        return -1;
    return 0;
}

int sc_inject_into_process(HANDLE hProcess, const char *dll_path)
{
    SIZE_T   len = strlen(dll_path) + 1;
    LPVOID   remote;
    HMODULE  k32;
    FARPROC  load_library;
    HANDLE   hThread;
    DWORD    exit_code = 0;

    if (!hProcess || !dll_path || !dll_path[0])
        return -1;

    /* kernel32 shares its base across same-bitness processes, so this address
     * is valid in the target as well. */
    k32 = GetModuleHandleA("kernel32.dll");
    load_library = k32 ? GetProcAddress(k32, "LoadLibraryA") : NULL;
    if (!load_library)
        return -1;

    remote = VirtualAllocEx(hProcess, NULL, len, MEM_COMMIT | MEM_RESERVE,
                            PAGE_READWRITE);
    if (!remote)
        return -1;

    if (!WriteProcessMemory(hProcess, remote, dll_path, len, NULL)) {
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
        return -1;
    }

    /* uintptr_t cast is the documented injection idiom (silences the
     * incompatible-function-type warning). */
    hThread = CreateRemoteThread(hProcess, NULL, 0,
                                 (LPTHREAD_START_ROUTINE)(uintptr_t)load_library,
                                 remote, 0, NULL);
    if (!hThread) {
        VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
        return -1;
    }

    WaitForSingleObject(hThread, INFINITE);
    GetExitCodeThread(hThread, &exit_code);   /* low bits of the HMODULE */
    CloseHandle(hThread);
    VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);

    return (exit_code != 0) ? 0 : -1;   /* 0 => LoadLibrary failed in target */
}
