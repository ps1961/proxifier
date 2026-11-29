/*
 * sc_inject.c — injected DLL entry point. Port of inject/inject.dpr + the
 * InitModule/CleanUp lifecycle of inject/hook.pas.
 *
 * When this DLL is loaded into a target process it reads the configuration,
 * initialises the pseudo-DNS map and installs the WinSock hooks, so the host
 * process's outbound TCP is routed through the proxy chain. The proxy engine
 * (proxy32 core) is linked straight in rather than loaded as a separate
 * proxy32.dll.
 *
 * Getting this DLL into a process (CreateRemoteThread/LoadLibrary, a debug
 * loader, or AppInit) is the loader's job and lives in the launcher phase,
 * not here. Build: see the `dll` target in the Makefile.
 */
#include "sc_wshook.h"
#include "sc_prochook.h"
#include "sc_apihook.h"
#include "sc_dns.h"
#include "sc_config.h"
#include "sc_net.h"
#include "sc_log.h"

#include <windows.h>
#include <string.h>

/* Configuration shared with the hook layer. */
sc_config sc_g_cfg;

static int g_started = 0;

static void resolve_config_path(char *out, size_t outlen)
{
    /* Mirrors the original env-var based config selection. */
    if (GetEnvironmentVariableA("SOCKCAP_CONFIG", out, (DWORD)outlen) == 0 &&
        GetEnvironmentVariableA("FreeCAPConfigFile", out, (DWORD)outlen) == 0) {
        strncpy(out, "sockcap.conf", outlen - 1);
        out[outlen - 1] = '\0';
    }
}

static void init_module(void)
{
    char cfg_path[MAX_PATH];
    char log_from_env[MAX_PATH];

    if (g_started)
        return;
    g_started = 1;

    resolve_config_path(cfg_path, sizeof(cfg_path));

    sc_config_defaults(&sc_g_cfg);
    sc_config_load(&sc_g_cfg, cfg_path);  /* defaults kept if it fails */

    /* FreeCAPLogFile / FreeCAPLogLevel overrides, as in cfg.pas. */
    if (GetEnvironmentVariableA("SOCKCAP_LOGFILE", log_from_env,
                                sizeof(log_from_env)) != 0 ||
        GetEnvironmentVariableA("FreeCAPLogFile", log_from_env,
                                sizeof(log_from_env)) != 0) {
        snprintf(sc_g_cfg.log_file, sizeof(sc_g_cfg.log_file), "%s", log_from_env);
    }

    sc_log_open(sc_g_cfg.log_file, sc_g_cfg.log_level);
    sc_log(SC_LOG_FREECAP, "SockCap inject attached (pid %lu)",
           (unsigned long)GetCurrentProcessId());

    sc_net_init();
    sc_dns_init();
    sc_wshook_install();
    sc_apihook_install();    /* keep late-bound/packed clients hooked */
    sc_prochook_install();   /* capture child processes too */
}

static void cleanup_module(void)
{
    if (!g_started)
        return;
    sc_prochook_remove();
    sc_apihook_remove();
    sc_wshook_remove();
    sc_dns_fini();
    sc_net_cleanup();
    sc_log(SC_LOG_FREECAP, "SockCap inject detached");
    sc_log_close();
    g_started = 0;
}

/*
 * Unique no-op export: its presence lets a loader detect that this exact DLL
 * is already resident (so it is not injected twice), mirroring the original's
 * GUID-named guard export.
 */
__declspec(dllexport) BOOL sockcap_inject_marker(void)
{
    return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(inst);
        init_module();
        break;
    case DLL_PROCESS_DETACH:
        cleanup_module();
        break;
    default:
        break;
    }
    return TRUE;
}
