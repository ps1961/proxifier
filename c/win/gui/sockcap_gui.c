/*
 * sockcap_gui.c — Win32 GUI for SockCap: the "SockCap Control" window.
 *
 * A list of program profiles (one icon per saved program) with the classic
 * SocksCap buttons: New..., Delete, Change..., Save Profiles, Run Socksified!.
 * "Run Socksified!" starts the selected program with inject.dll loaded, so its
 * traffic goes through the proxy chain. The proxy chain itself is edited in the
 * File > Proxy settings dialog. Pure Win32 + dialog resources (no VCL); the C
 * counterpart of freecap's Main/profile forms.
 */
#include <winsock2.h>   /* before windows.h to satisfy the WinSock headers */
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shlobj.h>
#include <stdio.h>
#include <string.h>

#include "sc_config.h"
#include "sc_profiles.h"
#include "sc_injectproc.h"
#include "resource.h"

static sc_config   g_cfg;                    /* proxy chain and settings     */
static char        g_cfgpath[MAX_PATH * 2];
static sc_profiles g_profiles;               /* program profiles             */
static char        g_profpath[MAX_PATH * 2];
static int         g_dirty;                  /* profiles changed since saved */
static int         g_view_changed;           /* view mode changed by the user since saved */
static HINSTANCE   g_inst;
static HWND        g_dlg;                    /* main window                  */
static HIMAGELIST  g_himl_large, g_himl_small;

/* ====================================================================== */
/* helpers                                                                */
/* ====================================================================== */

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

static void error_box(HWND parent, const char *what, DWORD err)
{
    char *sys = NULL, msg[1400];
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER |
                   FORMAT_MESSAGE_IGNORE_INSERTS, NULL, err, 0, (LPSTR)&sys, 0, NULL);
    snprintf(msg, sizeof(msg), "%s\n\n%s (error %lu)", what, sys ? sys : "", (unsigned long)err);
    if (sys) LocalFree(sys);
    MessageBoxA(parent, msg, "SockCap", MB_ICONERROR);
}

/* Where the proxy config and the profile list live. SOCKCAP_CONFIG and
 * SOCKCAP_PROFILES override them; profiles default to %APPDATA%\SockCap (a
 * per-user place that is writable even when the program sits in Program Files). */
static void init_paths(void)
{
    char dir[MAX_PATH], appdata[MAX_PATH];

    exe_dir(dir, sizeof(dir));
    if (GetEnvironmentVariableA("SOCKCAP_CONFIG", g_cfgpath, sizeof(g_cfgpath)) == 0)
        snprintf(g_cfgpath, sizeof(g_cfgpath), "%ssockcap.conf", dir);

    if (GetEnvironmentVariableA("SOCKCAP_PROFILES", g_profpath, sizeof(g_profpath)) == 0) {
        if (GetEnvironmentVariableA("APPDATA", appdata, sizeof(appdata)) != 0) {
            char folder[MAX_PATH + 16];          /* %APPDATA% (<= MAX_PATH) + "\\SockCap" */
            snprintf(folder, sizeof(folder), "%s\\SockCap", appdata);
            CreateDirectoryA(folder, NULL);
            snprintf(g_profpath, sizeof(g_profpath), "%s\\profiles.conf", folder);
        } else {
            snprintf(g_profpath, sizeof(g_profpath), "%ssockcap_profiles.conf", dir);
        }
    }
}

/* ====================================================================== */
/* proxy settings (the old main dialog)                                   */
/* ====================================================================== */

static void refresh_chain(HWND dlg)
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

static int edit_proxy(HWND parent, sc_proxy_item *item)
{
    return (int)DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_PROXY), parent,
                                proxy_proc, (LPARAM)item) == IDOK;
}

static void settings_to_controls(HWND dlg)
{
    HWND cb = GetDlgItem(dlg, IDC_RESOLVE);
    char hx[16];
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"Local only");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"Local, then remote");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"Remote (via proxy)");
    SendMessage(cb, CB_SETCURSEL, g_cfg.resolve_dns, 0);
    SetDlgItemInt(dlg, IDC_TIMEOUT, g_cfg.timeout_ms, FALSE);
    snprintf(hx, sizeof(hx), "0x%X", g_cfg.log_level);
    SetDlgItemTextA(dlg, IDC_LOGLEVEL, hx);
    refresh_chain(dlg);
}

static void settings_from_controls(HWND dlg)
{
    char hx[32];
    g_cfg.timeout_ms  = (int)GetDlgItemInt(dlg, IDC_TIMEOUT, NULL, FALSE);
    g_cfg.resolve_dns = (int)SendMessage(GetDlgItem(dlg, IDC_RESOLVE), CB_GETCURSEL, 0, 0);
    GetDlgItemTextA(dlg, IDC_LOGLEVEL, hx, sizeof(hx));
    g_cfg.log_level = (unsigned)strtoul(hx, NULL, 0);
}

static INT_PTR CALLBACK settings_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg) {
    case WM_INITDIALOG:
        settings_to_controls(dlg);
        return TRUE;

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_ADD: {
            sc_proxy_item it;
            memset(&it, 0, sizeof(it));
            it.version = SC_PROXY_SOCKS5; it.port = 1080; it.in_use = 1;
            if (edit_proxy(dlg, &it) && g_cfg.chain.count < SC_MAX_CHAIN)
                g_cfg.chain.items[g_cfg.chain.count++] = it;
            refresh_chain(dlg);
            return TRUE;
        }
        case IDC_EDIT: {
            int s = (int)SendMessage(GetDlgItem(dlg, IDC_LIST), LB_GETCURSEL, 0, 0);
            if (s >= 0 && s < g_cfg.chain.count) {
                sc_proxy_item it = g_cfg.chain.items[s];
                if (edit_proxy(dlg, &it))
                    g_cfg.chain.items[s] = it;
                refresh_chain(dlg);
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
                refresh_chain(dlg);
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
                refresh_chain(dlg);
                SendMessage(lb, LB_SETCURSEL, t, 0);
            }
            return TRUE;
        }
        case IDOK:                                   /* save and close */
            settings_from_controls(dlg);
            if (sc_config_save(&g_cfg, g_cfgpath) != 0) {
                MessageBoxA(dlg, "Could not write the proxy config file.", "SockCap", MB_ICONERROR);
                return TRUE;
            }
            EndDialog(dlg, IDOK);
            return TRUE;
        case IDCANCEL:                               /* discard: reload what is on disk */
            sc_config_defaults(&g_cfg);
            sc_config_load(&g_cfg, g_cfgpath);
            EndDialog(dlg, IDCANCEL);
            return TRUE;
        }
        return FALSE;
    }
    return FALSE;
}

/* ====================================================================== */
/* profile dialog (New / Change)                                          */
/* ====================================================================== */

typedef struct { sc_profile p; int idx; int result_idx; } pdlg_ctx;

static void browse_program(HWND dlg)
{
    char file[MAX_PATH] = "";
    OPENFILENAMEA ofn;

    GetDlgItemTextA(dlg, IDC_PPATH, file, sizeof(file));
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = dlg;
    ofn.lpstrFilter = "Programs (*.exe;*.com;*.bat)\0*.exe;*.com;*.bat\0All files\0*.*\0";
    ofn.lpstrFile   = file;
    ofn.nMaxFile    = sizeof(file);
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    ofn.lpstrTitle  = "Select a program";
    if (!GetOpenFileNameA(&ofn))
        return;
    SetDlgItemTextA(dlg, IDC_PPATH, file);
    {   /* like SocksCap: an empty name is filled from the file name */
        char name[SC_PROFILE_NAME];
        GetDlgItemTextA(dlg, IDC_PNAME, name, sizeof(name));
        if (name[0] == '\0') {
            sc_profile_default_name(file, name, sizeof(name));
            SetDlgItemTextA(dlg, IDC_PNAME, name);
        }
    }
}

static void browse_folder(HWND dlg)
{
    BROWSEINFOA bi;
    char dir[MAX_PATH] = "";
    LPITEMIDLIST pidl;

    ZeroMemory(&bi, sizeof(bi));
    bi.hwndOwner = dlg;
    bi.lpszTitle = "Select the working directory";
    bi.ulFlags   = BIF_RETURNONLYFSDIRS;
    pidl = SHBrowseForFolderA(&bi);
    if (!pidl)
        return;
    if (SHGetPathFromIDListA(pidl, dir))
        SetDlgItemTextA(dlg, IDC_PDIR, dir);
    CoTaskMemFree(pidl);
}

static INT_PTR CALLBACK profile_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    static pdlg_ctx *ctx;

    switch (msg) {
    case WM_INITDIALOG:
        ctx = (pdlg_ctx *)lp;
        SetWindowTextA(dlg, ctx->idx < 0 ? "New profile" : "Change profile");
        SetDlgItemTextA(dlg, IDC_PNAME, ctx->p.name);
        SetDlgItemTextA(dlg, IDC_PPATH, ctx->p.path);
        SetDlgItemTextA(dlg, IDC_PARGS, ctx->p.args);
        SetDlgItemTextA(dlg, IDC_PDIR,  ctx->p.workdir);
        return TRUE;

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_PBROWSE:    browse_program(dlg); return TRUE;
        case IDC_PDIRBROWSE: browse_folder(dlg);  return TRUE;
        case IDOK: {
            sc_profile p;
            int rc;
            memset(&p, 0, sizeof(p));
            GetDlgItemTextA(dlg, IDC_PNAME, p.name, sizeof(p.name));
            GetDlgItemTextA(dlg, IDC_PPATH, p.path, sizeof(p.path));
            GetDlgItemTextA(dlg, IDC_PARGS, p.args, sizeof(p.args));
            GetDlgItemTextA(dlg, IDC_PDIR,  p.workdir, sizeof(p.workdir));
            if (!sc_profile_valid(&p)) {
                MessageBoxA(dlg, "Name and Program are required.", "SockCap", MB_ICONWARNING);
                return TRUE;
            }
            rc = ctx->idx < 0 ? sc_profiles_add(&g_profiles, &p)
                              : sc_profiles_update(&g_profiles, ctx->idx, &p);
            if (rc == -2) {
                MessageBoxA(dlg, "A profile with this name already exists.", "SockCap", MB_ICONWARNING);
                return TRUE;
            }
            if (rc < 0) {
                MessageBoxA(dlg, "The profile could not be saved (too many profiles, or a field is too long).",
                            "SockCap", MB_ICONERROR);
                return TRUE;
            }
            ctx->result_idx = ctx->idx < 0 ? rc : ctx->idx;
            EndDialog(dlg, IDOK);
            return TRUE;
        }
        case IDCANCEL:
            EndDialog(dlg, IDCANCEL);
            return TRUE;
        }
        return FALSE;
    }
    return FALSE;
}

/* ====================================================================== */
/* main window: profile list                                              */
/* ====================================================================== */

static HWND list_wnd(void) { return GetDlgItem(g_dlg, IDC_PLIST); }

static int selected(void)
{
    return ListView_GetNextItem(list_wnd(), -1, LVNI_SELECTED);
}

/* Icon of a program for both image lists; a stock icon if there is none. */
static void add_icons(const char *path)
{
    HICON large = NULL, small = NULL;
    int own_l = 0, own_s = 0;

    ExtractIconExA(path, 0, &large, &small, 1);
    if (large) own_l = 1; else large = LoadIcon(NULL, IDI_APPLICATION);
    if (small) own_s = 1; else small = LoadIcon(NULL, IDI_APPLICATION);
    ImageList_AddIcon(g_himl_large, large);
    ImageList_AddIcon(g_himl_small, small);
    if (own_l) DestroyIcon(large);
    if (own_s) DestroyIcon(small);
}

static void set_view(int view)
{
    HWND lv = list_wnd();
    DWORD mode = view == SC_VIEW_SMALL ? LVS_SMALLICON :
                 view == SC_VIEW_LIST  ? LVS_LIST :
                 view == SC_VIEW_DETAILS ? LVS_REPORT : LVS_ICON;
    SetWindowLongA(lv, GWL_STYLE, (GetWindowLongA(lv, GWL_STYLE) & ~LVS_TYPEMASK) | mode);
    g_view_changed = (g_profiles.view != view) || g_view_changed;
    g_profiles.view = view;
    CheckMenuRadioItem(GetMenu(g_dlg), IDM_VIEW_LARGE, IDM_VIEW_DETAILS,
                       IDM_VIEW_LARGE + view, MF_BYCOMMAND);
}

static void update_buttons(void)
{
    int has = selected() >= 0;
    HMENU m = GetMenu(g_dlg);
    UINT on = MF_BYCOMMAND | MF_ENABLED, off = MF_BYCOMMAND | MF_GRAYED;

    EnableWindow(GetDlgItem(g_dlg, IDC_BTN_DELETE),   has);
    EnableWindow(GetDlgItem(g_dlg, IDC_BTN_CHANGE),   has);
    EnableWindow(GetDlgItem(g_dlg, IDC_BTN_RUN),      has);
    EnableWindow(GetDlgItem(g_dlg, IDC_BTN_SAVEPROF), g_dirty);
    EnableMenuItem(m, IDM_DELETE, has ? on : off);
    EnableMenuItem(m, IDM_CHANGE, has ? on : off);
    EnableMenuItem(m, IDM_RUN,    has ? on : off);
    EnableMenuItem(m, IDM_SAVE,   g_dirty ? on : off);
}

/* Rebuild the list from g_profiles and select item `sel` (or none). */
static void refill(int sel)
{
    HWND lv = list_wnd();
    int i;

    ListView_DeleteAllItems(lv);
    ImageList_RemoveAll(g_himl_large);
    ImageList_RemoveAll(g_himl_small);
    for (i = 0; i < g_profiles.count; ++i) {
        LVITEMA it;
        add_icons(g_profiles.items[i].path);
        ZeroMemory(&it, sizeof(it));
        it.mask    = LVIF_TEXT | LVIF_IMAGE;
        it.iItem   = i;
        it.pszText = g_profiles.items[i].name;
        it.iImage  = i;
        SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&it);
        { LVITEMA sub; ZeroMemory(&sub, sizeof(sub));
          sub.iSubItem = 1; sub.pszText = g_profiles.items[i].path;
          SendMessageA(lv, LVM_SETITEMTEXTA, (WPARAM)i, (LPARAM)&sub); }
    }
    if (sel >= 0 && sel < g_profiles.count)
        ListView_SetItemState(lv, sel, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    update_buttons();
}

static void do_new(void)
{
    pdlg_ctx ctx;
    ZeroMemory(&ctx, sizeof(ctx));
    ctx.idx = -1;
    if (DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_PROFILE), g_dlg, profile_proc, (LPARAM)&ctx) == IDOK) {
        g_dirty = 1;
        refill(ctx.result_idx);
    }
}

static void do_change(void)
{
    pdlg_ctx ctx;
    int s = selected();
    if (s < 0) return;
    ZeroMemory(&ctx, sizeof(ctx));
    ctx.p = g_profiles.items[s];
    ctx.idx = s;
    if (DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_PROFILE), g_dlg, profile_proc, (LPARAM)&ctx) == IDOK) {
        g_dirty = 1;
        refill(ctx.result_idx);
    }
}

static void do_delete(void)
{
    char msg[SC_PROFILE_NAME + 40];
    int s = selected();
    if (s < 0) return;
    snprintf(msg, sizeof(msg), "Delete profile \"%s\"?", g_profiles.items[s].name);
    if (MessageBoxA(g_dlg, msg, "Delete profile", MB_YESNO | MB_ICONQUESTION) != IDYES)
        return;
    sc_profiles_remove(&g_profiles, s);
    g_dirty = 1;
    refill(s < g_profiles.count ? s : g_profiles.count - 1);
}

static int do_save(void)
{
    if (sc_profiles_save(&g_profiles, g_profpath) != 0) {
        char msg[MAX_PATH * 2 + 64];
        snprintf(msg, sizeof(msg), "Could not write the profile list:\n%s", g_profpath);
        MessageBoxA(g_dlg, msg, "SockCap", MB_ICONERROR);
        return -1;
    }
    g_dirty = 0;
    g_view_changed = 0;
    update_buttons();
    return 0;
}

static int chain_in_use(void)
{
    int i, n = 0;
    for (i = 0; i < g_cfg.chain.count; ++i)
        if (g_cfg.chain.items[i].in_use) n++;
    return n;
}

/* Start the selected program suspended, load inject.dll into it, resume. */
static void do_run(void)
{
    char dir[MAX_PATH], dll[MAX_PATH * 2], cmd[SC_PROFILE_PATH + SC_PROFILE_ARGS + 8];
    char cwd[SC_PROFILE_PATH];
    const sc_profile *p;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    int s = selected();

    if (s < 0) return;
    p = &g_profiles.items[s];

    if (chain_in_use() == 0) {
        MessageBoxA(g_dlg, "No proxy server is enabled, so the program would have no way out.\n\n"
                           "Add one in File > Proxy settings...", "SockCap", MB_ICONWARNING);
        return;
    }
    exe_dir(dir, sizeof(dir));
    snprintf(dll, sizeof(dll), "%sinject.dll", dir);
    if (GetFileAttributesA(dll) == INVALID_FILE_ATTRIBUTES) {
        MessageBoxA(g_dlg, "inject.dll was not found next to SockCap.", "SockCap", MB_ICONERROR);
        return;
    }
    if (sc_profile_cmdline(p, cmd, sizeof(cmd)) == 0) {
        MessageBoxA(g_dlg, "The command line is too long.", "SockCap", MB_ICONERROR);
        return;
    }

    /* working directory: as set, else the program's own folder */
    if (p->workdir[0]) {
        snprintf(cwd, sizeof(cwd), "%s", p->workdir);
    } else {
        char *slash;
        snprintf(cwd, sizeof(cwd), "%s", p->path);
        slash = strrchr(cwd, '\\');
        if (!slash) slash = strrchr(cwd, '/');
        if (slash) *slash = '\0'; else cwd[0] = '\0';
    }

    SetEnvironmentVariableA("SOCKCAP_CONFIG", g_cfgpath);      /* the injected DLL loads this chain */
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL,
                        cwd[0] ? cwd : NULL, &si, &pi)) {
        error_box(g_dlg, "Could not start the program.", GetLastError());
        return;
    }
    if (sc_inject_into_process(pi.hProcess, dll) != 0) {
        MessageBoxA(g_dlg, "The program started, but SockCap could not load into it.\n\n"
                           "This usually means a 32-bit program with the 64-bit build (or the other way round).",
                    "SockCap", MB_ICONERROR);
        TerminateProcess(pi.hProcess, 1);
    } else {
        ResumeThread(pi.hThread);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void do_settings(void)
{
    DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_SETTINGS), g_dlg, settings_proc, 0);
}

static void do_about(void)
{
    MessageBoxA(g_dlg,
        "SockCap\n\n"
        "Runs programs through a chain of SOCKS4/SOCKS5/HTTP proxies.\n"
        "A C port of FreeCap/SockCap (c) 2003-2005 Max Artemev.\n\n"
        "License: GNU General Public License, version 2.",
        "About SockCap", MB_ICONINFORMATION);
}

/* Offer to save pending changes; returns 0 to go on, -1 to stay. A changed view
 * mode alone is saved quietly: it is a preference, not something to ask about. */
static int confirm_close(void)
{
    if (!g_dirty) {
        if (g_view_changed)
            do_save();
        return 0;
    }
    switch (MessageBoxA(g_dlg, "Save changes to the profile list?", "SockCap",
                        MB_YESNOCANCEL | MB_ICONQUESTION)) {
    case IDYES:    return do_save();
    case IDNO:     return 0;
    default:       return -1;
    }
}

/* ---- layout ------------------------------------------------------------ */

#define MARGIN 8
#define BTN_W  104
#define BTN_H  26

static void layout(void)
{
    RECT rc;
    int cw, ch, bx;
    HWND h;

    if (!g_dlg) return;
    GetClientRect(g_dlg, &rc);
    cw = rc.right; ch = rc.bottom;
    bx = cw - MARGIN - BTN_W;

    MoveWindow(list_wnd(), MARGIN, MARGIN, bx - 2 * MARGIN, ch - 2 * MARGIN, TRUE);
    if ((h = GetDlgItem(g_dlg, IDC_BTN_NEW)))      MoveWindow(h, bx, MARGIN,                 BTN_W, BTN_H, TRUE);
    if ((h = GetDlgItem(g_dlg, IDC_BTN_DELETE)))   MoveWindow(h, bx, MARGIN + (BTN_H + 6),   BTN_W, BTN_H, TRUE);
    if ((h = GetDlgItem(g_dlg, IDC_BTN_CHANGE)))   MoveWindow(h, bx, MARGIN + 2 * (BTN_H + 6), BTN_W, BTN_H, TRUE);
    if ((h = GetDlgItem(g_dlg, IDC_BTN_SAVEPROF))) MoveWindow(h, bx, MARGIN + 3 * (BTN_H + 6) + 14, BTN_W, BTN_H, TRUE);
    if ((h = GetDlgItem(g_dlg, IDC_BTN_RUN)))      MoveWindow(h, bx, ch - MARGIN - BTN_H,    BTN_W, BTN_H, TRUE);
}

static void init_list(void)
{
    HWND lv = list_wnd();
    LVCOLUMNA col;

    g_himl_large = ImageList_Create(32, 32, ILC_COLOR32 | ILC_MASK, 8, 8);
    g_himl_small = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 8, 8);
    ListView_SetImageList(lv, g_himl_large, LVSIL_NORMAL);
    ListView_SetImageList(lv, g_himl_small, LVSIL_SMALL);

    ZeroMemory(&col, sizeof(col));
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    col.cx = 140; col.pszText = "Name";    col.iSubItem = 0;
    SendMessageA(lv, LVM_INSERTCOLUMNA, 0, (LPARAM)&col);
    col.cx = 280; col.pszText = "Program"; col.iSubItem = 1;
    SendMessageA(lv, LVM_INSERTCOLUMNA, 1, (LPARAM)&col);
}

static INT_PTR CALLBACK control_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_INITDIALOG:
        g_dlg = dlg;
        init_list();
        set_view(g_profiles.view);
        g_view_changed = 0;                           /* the initial view is what is on disk */
        refill(-1);                                   /* nothing selected at start, like SocksCap */
        layout();
        return TRUE;

    case WM_SIZE:
        layout();
        return TRUE;

    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        mm->ptMinTrackSize.x = 440;
        mm->ptMinTrackSize.y = 300;
        return TRUE;
    }

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_BTN_NEW:     case IDM_NEW:      do_new();      return TRUE;
        case IDC_BTN_DELETE:  case IDM_DELETE:   do_delete();   return TRUE;
        case IDC_BTN_CHANGE:  case IDM_CHANGE:   do_change();   return TRUE;
        case IDC_BTN_SAVEPROF:case IDM_SAVE:     do_save();     return TRUE;
        case IDC_BTN_RUN:     case IDM_RUN:      do_run();      return TRUE;
        case IDM_SETTINGS:                       do_settings(); return TRUE;
        case IDM_ABOUT:                          do_about();    return TRUE;
        case IDM_VIEW_LARGE:   set_view(SC_VIEW_LARGE);   return TRUE;
        case IDM_VIEW_SMALL:   set_view(SC_VIEW_SMALL);   return TRUE;
        case IDM_VIEW_LIST:    set_view(SC_VIEW_LIST);    return TRUE;
        case IDM_VIEW_DETAILS: set_view(SC_VIEW_DETAILS); return TRUE;
        case IDM_EXIT:
            if (confirm_close() == 0) EndDialog(dlg, 0);
            return TRUE;
        case IDOK:                  /* Enter and Esc must not close or run anything by accident */
        case IDCANCEL:
            return TRUE;
        }
        return FALSE;

    case WM_NOTIFY: {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->idFrom != IDC_PLIST)
            return FALSE;
        switch (nm->code) {
        case NM_DBLCLK:                      do_run(); break;                 /* double click = run */
        case LVN_ITEMCHANGED:                update_buttons(); break;
        case LVN_KEYDOWN: {
            WORD vk = ((NMLVKEYDOWN *)lp)->wVKey;
            if (vk == VK_DELETE)      do_delete();
            else if (vk == VK_RETURN) do_run();
            break;
        }
        }
        return TRUE;
    }

    case WM_CLOSE:
        if (confirm_close() == 0) EndDialog(dlg, 0);
        return TRUE;
    }
    return FALSE;
}

/* ====================================================================== */

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
    INITCOMMONCONTROLSEX icc;
    (void)prev; (void)cmd; (void)show;

    g_inst = inst;
    icc.dwSize = sizeof(icc);
    icc.dwICC  = ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icc);

    init_paths();
    sc_config_defaults(&g_cfg);
    sc_config_load(&g_cfg, g_cfgpath);              /* defaults kept if missing */
    sc_profiles_init(&g_profiles);
    sc_profiles_load(&g_profiles, g_profpath);      /* empty list if missing    */

    DialogBoxParamA(inst, MAKEINTRESOURCEA(IDD_CONTROL), NULL, control_proc, 0);
    return 0;
}
