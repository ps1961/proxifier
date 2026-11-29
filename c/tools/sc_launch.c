/*
 * sc_launch.c — SockCap launcher (sockcap.exe).
 *
 * Starts a target program with the WinSock interception DLL loaded, so its
 * outbound TCP is routed through the configured proxy chain. This is the C port
 * of the "run a program through FreeCap" path (freecap's suspend-create +
 * inject logic, see inject/SuspendInject.pas / Injector.pas).
 *
 * Mechanism (all standard, documented Win32):
 *   1. CreateProcess(..., CREATE_SUSPENDED) — start the target paused.
 *   2. Allocate memory in it, write the inject.dll path.
 *   3. CreateRemoteThread with LoadLibraryA as the entry point, so the target
 *      loads inject.dll itself; its DllMain installs the hooks.
 *   4. ResumeThread — the program runs, now proxified.
 *
 * Note: launcher and target must be the same bitness (a 64-bit sockcap.exe
 * drives 64-bit targets). Transparent capture of *child* processes needs the
 * CreateProcess hook inside inject.dll, which is a later phase; this launcher
 * injects the process it starts.
 *
 * Windows-only.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "sc_injectproc.h"

static void die(const char *what)
{
    DWORD e = GetLastError();
    char *msg = NULL;
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER |
                   FORMAT_MESSAGE_IGNORE_INSERTS, NULL, e, 0, (LPSTR)&msg, 0, NULL);
    fprintf(stderr, "sockcap: %s failed (error %lu): %s\n",
            what, (unsigned long)e, msg ? msg : "");
    if (msg) LocalFree(msg);
    exit(1);
}

/* Directory that contains sockcap.exe (with trailing backslash). */
static void launcher_dir(char *out, size_t outlen)
{
    char path[MAX_PATH];
    char *slash;
    GetModuleFileNameA(NULL, path, sizeof(path));
    slash = strrchr(path, '\\');
    if (slash) slash[1] = '\0';
    snprintf(out, outlen, "%s", path);
}

/* Build one command line from argv[start..argc), quoting each token that needs
 * it. Returns a malloc'd, caller-freed, writable buffer (CreateProcess needs
 * a mutable lpCommandLine). */
static char *build_cmdline(int argc, char **argv, int start)
{
    size_t cap = 1, i;
    char *cl;
    int k;

    for (k = start; k < argc; ++k)
        cap += strlen(argv[k]) + 3; /* spaces + possible quotes */

    cl = (char *)malloc(cap);
    if (!cl) { fprintf(stderr, "sockcap: out of memory\n"); exit(1); }
    cl[0] = '\0';

    for (k = start; k < argc; ++k) {
        int need_q = (argv[k][0] == '\0') || strpbrk(argv[k], " \t") != NULL;
        if (k > start) strcat(cl, " ");
        if (need_q) strcat(cl, "\"");
        strcat(cl, argv[k]);
        if (need_q) strcat(cl, "\"");
    }
    (void)i;
    return cl;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
        "SockCap launcher — run a program with its traffic proxified.\n"
        "usage: %s [options] <program> [args...]\n"
        "\n"
        "options:\n"
        "  --config <file>   set %%SOCKCAP_CONFIG%% for the target\n"
        "  --dll <path>      path to inject.dll (default: next to sockcap.exe)\n"
        "  --wait            wait for the program to exit, return its code\n"
        "\n"
        "example:\n"
        "  %s --config sockcap.conf --wait \"C:\\\\Windows\\\\System32\\\\curl.exe\" https://example.com\n",
        argv0, argv0);
}

int main(int argc, char **argv)
{
    const char *cfg = NULL;
    const char *dll = NULL;
    int wait = 0;
    int i, prog_start = -1;

    char dll_path[MAX_PATH * 2];
    char dir[MAX_PATH];
    char *cmdline;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD exit_code = 0;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) { cfg = argv[++i]; }
        else if (strcmp(argv[i], "--dll") == 0 && i + 1 < argc) { dll = argv[++i]; }
        else if (strcmp(argv[i], "--wait") == 0) { wait = 1; }
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]); return 0;
        }
        else { prog_start = i; break; }  /* first non-option = program */
    }

    if (prog_start < 0) { usage(argv[0]); return 2; }

    /* Resolve the DLL path. */
    if (dll) {
        snprintf(dll_path, sizeof(dll_path), "%s", dll);
    } else {
        launcher_dir(dir, sizeof(dir));
        snprintf(dll_path, sizeof(dll_path), "%sinject.dll", dir);
    }
    if (GetFileAttributesA(dll_path) == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "sockcap: inject.dll not found at '%s'\n", dll_path);
        return 1;
    }

    /* Make the config visible to the child via the environment it inherits. */
    if (cfg)
        SetEnvironmentVariableA("SOCKCAP_CONFIG", cfg);

    cmdline = build_cmdline(argc, argv, prog_start);

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));

    if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE,
                        CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        free(cmdline);
        die("CreateProcess");
    }
    free(cmdline);

    if (sc_inject_into_process(pi.hProcess, dll_path) != 0) {
        fprintf(stderr, "sockcap: injection failed "
                        "(wrong bitness or missing deps?)\n");
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 1;
    }

    ResumeThread(pi.hThread);
    fprintf(stderr, "sockcap: launched pid %lu with %s\n",
            (unsigned long)pi.dwProcessId, dll_path);

    if (wait) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &exit_code);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)exit_code;
}
