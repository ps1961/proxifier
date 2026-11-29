/*
 * sockcap_gui.c — Win32 GUI for SockCap: edit the proxy chain / settings and
 * launch a program proxified. Pure Win32 + dialog resources (no VCL), the
 * GUI counterpart of freecap's Main/config forms over this C core.
 */
#include <winsock2.h>   /* before windows.h to satisfy the WinSock headers */
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <stdio.h>
#include <string.h>

#include "sc_config.h"
#include "sc_injectproc.h"
#include "resource.h"

static sc_config g_cfg;
static char      g_cfgpath[MAX_PATH * 2];
static HINSTANCE g_inst;

/* ---- helpers ----------------------------------------------------------- */

static const char *ver_name(int v)
{
    switch (v) {
    case SC_PROXY_HTTP:   return "HTTP";
    case SC_PROXY_SOCKS4: return "SOCKS4";
    case SC_PROXY_SOCKS5: return "SOCKS5";
    default:              return "?";
    }
}

static void exe_dir(char *out, size_t cap)
{
    char path[MAX_PATH];
    char *slash;
    GetModuleFileNameA(NULL, path, sizeof(path));
    slash = strrchr(path, '\\');
    if (slash) slash[1] = '\0';
    snprintf(out, cap, "%s", path);
}

static void refresh_list(HWND dlg)
{
    HWND lb = GetDlgItem(dlg, IDC_LIST);
    int i, sel = (int)SendMessage(lb, LB_GETCURSEL, 0, 0);
    SendMessage(lb, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < g_cfg.chain.count; ++i) {
        const sc_proxy_item *p = &g_cfg.chain.items[i];
        char line[320];
        snprintf(line, sizeof(line), "%s:%d  [%s]%s%s",
                 p->server, p->port, ver_name(p->version),
                 p->in_use ? "" : "  (disabled)",
                 p->auth ? (p->ntlm ? "  auth:NTLM" : "  auth") : "");
        SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)line);
    }
    if (sel >= 0 && sel < g_cfg.chain.count)
        SendMessage(lb, LB_SETCURSEL, sel, 0);
}

/* ---- proxy edit dialog ------------------------------------------------- */

static INT_PTR CALLBACK proxy_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    static sc_proxy_item *item;

    switch (msg) {
    case WM_INITDIALOG: {
        HWND cb = GetDlgItem(dlg, IDC_VERSION);
        item = (sc_proxy_item *)lp;
        SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"HTTP (CONNECT)");
        SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"SOCKS4 / 4a");
        SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"SOCKS5");
        SendMessage(cb, CB_SETCURSEL,
                    item->version == SC_PROXY_HTTP ? 0 :
                    item->version == SC_PROXY_SOCKS4 ? 1 : 2, 0);
        SetDlgItemTextA(dlg, IDC_SERVER, item->server);
        SetDlgItemInt(dlg, IDC_PORT, item->port ? item->port : 1080, FALSE);
        CheckDlgButton(dlg, IDC_INUSE, item->in_use ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(dlg, IDC_AUTH,  item->auth   ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(dlg, IDC_NTLM,  item->ntlm   ? BST_CHECKED : BST_UNCHECKED);
        SetDlgItemTextA(dlg, IDC_LOGIN,    item->login);
        SetDlgItemTextA(dlg, IDC_PASSWORD, item->password);
        SetDlgItemTextA(dlg, IDC_IDENT,    item->ident);
        SetDlgItemTextA(dlg, IDC_DOMAIN,   item->domain);
        return TRUE;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            int sel = (int)SendMessage(GetDlgItem(dlg, IDC_VERSION), CB_GETCURSEL, 0, 0);
            item->version = sel == 0 ? SC_PROXY_HTTP :
                            sel == 1 ? SC_PROXY_SOCKS4 : SC_PROXY_SOCKS5;
            GetDlgItemTextA(dlg, IDC_SERVER, item->server, sizeof(item->server));
            item->port    = (int)GetDlgItemInt(dlg, IDC_PORT, NULL, FALSE);
            item->in_use  = IsDlgButtonChecked(dlg, IDC_INUSE) == BST_CHECKED;
            item->auth    = IsDlgButtonChecked(dlg, IDC_AUTH)  == BST_CHECKED;
            item->ntlm    = IsDlgButtonChecked(dlg, IDC_NTLM)  == BST_CHECKED;
            GetDlgItemTextA(dlg, IDC_LOGIN,    item->login,    sizeof(item->login));
            GetDlgItemTextA(dlg, IDC_PASSWORD, item->password, sizeof(item->password));
            GetDlgItemTextA(dlg, IDC_IDENT,    item->ident,    sizeof(item->ident));
            GetDlgItemTextA(dlg, IDC_DOMAIN,   item->domain,   sizeof(item->domain));
            if (item->server[0] == '\0') {
                MessageBoxA(dlg, "Server must not be empty.", "SockCap", MB_ICONWARNING);
                return TRUE;
            }
            EndDialog(dlg, IDOK);
        } else if (LOWORD(wp) == IDCANCEL) {
            EndDialog(dlg, IDCANCEL);
        }
        return TRUE;
    }
    return FALSE;
}

static int edit_item(HWND parent, sc_proxy_item *item)
{
    return (int)DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_PROXY), parent,
                                proxy_proc, (LPARAM)item) == IDOK;
}

/* ---- launch a program proxified --------------------------------------- */

static void run_program(HWND dlg)
{
    char file[MAX_PATH] = "";
    OPENFILENAMEA ofn;
    char dir[MAX_PATH], dll[MAX_PATH * 2];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;

    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = dlg;
    ofn.lpstrFilter = "Programs (*.exe)\0*.exe\0All files\0*.*\0";
    ofn.lpstrFile   = file;
    ofn.nMaxFile    = sizeof(file);
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrTitle  = "Select a program to run through the proxy chain";
    if (!GetOpenFileNameA(&ofn))
        return;

    /* Make sure the injected DLL loads this very config. */
    SetEnvironmentVariableA("SOCKCAP_CONFIG", g_cfgpath);

    exe_dir(dir, sizeof(dir));
    snprintf(dll, sizeof(dll), "%sinject.dll", dir);
    if (GetFileAttributesA(dll) == INVALID_FILE_ATTRIBUTES) {
        MessageBoxA(dlg, "inject.dll not found next to the GUI.", "SockCap",
                    MB_ICONERROR);
        return;
    }

    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessA(NULL, file, NULL, NULL, FALSE, CREATE_SUSPENDED,
                        NULL, NULL, &si, &pi)) {
        MessageBoxA(dlg, "CreateProcess failed.", "SockCap", MB_ICONERROR);
        return;
    }
    if (sc_inject_into_process(pi.hProcess, dll) != 0) {
        MessageBoxA(dlg, "Injection failed (check 32/64-bit match).", "SockCap",
                    MB_ICONERROR);
        TerminateProcess(pi.hProcess, 1);
    } else {
        ResumeThread(pi.hThread);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---- main dialog ------------------------------------------------------- */

static void load_controls(HWND dlg)
{
    HWND cb = GetDlgItem(dlg, IDC_RESOLVE);
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"Local only");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"Local, then remote");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"Remote (via proxy)");
    SendMessage(cb, CB_SETCURSEL, g_cfg.resolve_dns, 0);
    SetDlgItemInt(dlg, IDC_TIMEOUT, g_cfg.timeout_ms, FALSE);
    {
        char hx[16];
        snprintf(hx, sizeof(hx), "0x%X", g_cfg.log_level);
        SetDlgItemTextA(dlg, IDC_LOGLEVEL, hx);
    }
    refresh_list(dlg);
}

static void pull_controls(HWND dlg)
{
    char hx[32];
    g_cfg.timeout_ms  = (int)GetDlgItemInt(dlg, IDC_TIMEOUT, NULL, FALSE);
    g_cfg.resolve_dns = (int)SendMessage(GetDlgItem(dlg, IDC_RESOLVE), CB_GETCURSEL, 0, 0);
    GetDlgItemTextA(dlg, IDC_LOGLEVEL, hx, sizeof(hx));
    g_cfg.log_level = (unsigned)strtoul(hx, NULL, 0);
}

static INT_PTR CALLBACK main_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case WM_INITDIALOG:
        load_controls(dlg);
        return TRUE;

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_ADD: {
            sc_proxy_item it;
            memset(&it, 0, sizeof(it));
            it.version = SC_PROXY_SOCKS5; it.port = 1080; it.in_use = 1;
            if (edit_item(dlg, &it) && g_cfg.chain.count < SC_MAX_CHAIN)
                g_cfg.chain.items[g_cfg.chain.count++] = it;
            refresh_list(dlg);
            return TRUE;
        }
        case IDC_EDIT: {
            int s = (int)SendMessage(GetDlgItem(dlg, IDC_LIST), LB_GETCURSEL, 0, 0);
            if (s >= 0 && s < g_cfg.chain.count) {
                sc_proxy_item it = g_cfg.chain.items[s];
                if (edit_item(dlg, &it))
                    g_cfg.chain.items[s] = it;
                refresh_list(dlg);
            }
            return TRUE;
        }
        case IDC_REMOVE: {
            int s = (int)SendMessage(GetDlgItem(dlg, IDC_LIST), LB_GETCURSEL, 0, 0);
            if (s >= 0 && s < g_cfg.chain.count) {
                int i;
                for (i = s; i < g_cfg.chain.count - 1; ++i)
                    g_cfg.chain.items[i] = g_cfg.chain.items[i + 1];
                g_cfg.chain.count--;
                refresh_list(dlg);
            }
            return TRUE;
        }
        case IDC_UP:
        case IDC_DOWN: {
            HWND lb = GetDlgItem(dlg, IDC_LIST);
            int s = (int)SendMessage(lb, LB_GETCURSEL, 0, 0);
            int t = (LOWORD(wp) == IDC_UP) ? s - 1 : s + 1;
            if (s >= 0 && t >= 0 && t < g_cfg.chain.count) {
                sc_proxy_item tmp = g_cfg.chain.items[s];
                g_cfg.chain.items[s] = g_cfg.chain.items[t];
                g_cfg.chain.items[t] = tmp;
                refresh_list(dlg);
                SendMessage(lb, LB_SETCURSEL, t, 0);
            }
            return TRUE;
        }
        case IDC_SAVE:
            pull_controls(dlg);
            if (sc_config_save(&g_cfg, g_cfgpath) == 0)
                MessageBoxA(dlg, "Configuration saved.", "SockCap", MB_ICONINFORMATION);
            else
                MessageBoxA(dlg, "Could not write the config file.", "SockCap", MB_ICONERROR);
            return TRUE;
        case IDC_RUN:
            pull_controls(dlg);
            sc_config_save(&g_cfg, g_cfgpath);   /* run against what's shown */
            run_program(dlg);
            return TRUE;
        case IDCANCEL:
            EndDialog(dlg, 0);
            return TRUE;
        }
        return FALSE;

    case WM_CLOSE:
        EndDialog(dlg, 0);
        return TRUE;
    }
    return FALSE;
}

/* ---- entry point ------------------------------------------------------- */

static void resolve_cfg_path(void)
{
    if (GetEnvironmentVariableA("SOCKCAP_CONFIG", g_cfgpath, sizeof(g_cfgpath)) == 0) {
        char dir[MAX_PATH];
        exe_dir(dir, sizeof(dir));
        snprintf(g_cfgpath, sizeof(g_cfgpath), "%ssockcap.conf", dir);
    }
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
    INITCOMMONCONTROLSEX icc;
    (void)prev; (void)cmd; (void)show;

    g_inst = inst;
    icc.dwSize = sizeof(icc);
    icc.dwICC  = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    resolve_cfg_path();
    sc_config_defaults(&g_cfg);
    sc_config_load(&g_cfg, g_cfgpath);   /* keep defaults if missing */

    DialogBoxParamA(inst, MAKEINTRESOURCEA(IDD_MAIN), NULL, main_proc, 0);
    return 0;
}
