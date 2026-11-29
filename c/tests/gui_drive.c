/*
 * gui_drive.c — drives the "SockCap Control" window by window messages.
 *
 * Buttons that open a modal dialog or a message box are POSTed (BM_CLICK via
 * SendMessage would block until that dialog closes, and nobody could close it).
 * Control ids must match win/gui/resource.h.
 */
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IDC_PLIST 2001
#define B_NEW 2002
#define B_DELETE 2003
#define B_CHANGE 2004
#define B_SAVE 2005
#define B_RUN 2006

static HWND main_wnd(void)           { return FindWindowA("#32770", "SockCap Control"); }
static HWND dlg_by_title(const char *t) { return FindWindowA("#32770", t); }

static int wait_for(HWND (*f)(const char *), const char *t, int ms)
{
    int i;
    for (i = 0; i < ms / 100; ++i) {
        if (f(t)) return 1;
        Sleep(100);
    }
    return 0;
}

static HWND main_by_title(const char *t) { (void)t; return main_wnd(); }

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "";
    HWND m, d, list;
    char buf[1024];

    if (!strcmp(cmd, "wait"))     { puts(wait_for(main_by_title, "", 30000) ? "found" : "NONE"); return 0; }
    if (!strcmp(cmd, "waitdlg"))  { puts(wait_for(dlg_by_title, argv[2], 15000) ? "found" : "NONE"); return 0; }
    if (!strcmp(cmd, "gone"))     { puts(main_wnd() ? "open" : "gone"); return 0; }

    if (!strcmp(cmd, "dset") || !strcmp(cmd, "dget") || !strcmp(cmd, "dclick")) {   /* dialog / message box by title */
        d = dlg_by_title(argv[2]);
        if (!d) { puts("NO DIALOG"); return 1; }
        if (!strcmp(cmd, "dset"))   SendMessageA(GetDlgItem(d, atoi(argv[3])), WM_SETTEXT, 0, (LPARAM)argv[4]);
        if (!strcmp(cmd, "dclick")) PostMessageA(GetDlgItem(d, atoi(argv[3])), BM_CLICK, 0, 0);
        if (!strcmp(cmd, "dget")) {
            buf[0] = 0;
            SendMessageA(GetDlgItem(d, atoi(argv[3])), WM_GETTEXT, sizeof(buf), (LPARAM)buf);
            puts(buf);
        }
        return 0;
    }

    m = main_wnd();
    if (!m) { puts("NO WINDOW"); return 1; }
    list = GetDlgItem(m, IDC_PLIST);

    if (!strcmp(cmd, "postclick")) { PostMessageA(GetDlgItem(m, atoi(argv[2])), BM_CLICK, 0, 0); return 0; }
    if (!strcmp(cmd, "sendclick")) { SendMessageA(GetDlgItem(m, atoi(argv[2])), BM_CLICK, 0, 0);  return 0; }
    if (!strcmp(cmd, "menu"))      { PostMessageA(m, WM_COMMAND, (WPARAM)atoi(argv[2]), 0); return 0; }
    if (!strcmp(cmd, "close"))     { PostMessageA(m, WM_CLOSE, 0, 0); return 0; }
    if (!strcmp(cmd, "key"))       {
        SendMessageA(list, WM_KEYDOWN, (WPARAM)atoi(argv[2]), 0);
        SendMessageA(list, WM_KEYUP,   (WPARAM)atoi(argv[2]), 0);
        return 0;
    }
    if (!strcmp(cmd, "state")) {
        printf("count=%d sel=%d view=%d delete=%d change=%d save=%d run=%d\n",
               (int)SendMessageA(list, LVM_GETITEMCOUNT, 0, 0),
               (int)SendMessageA(list, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED),
               (int)(GetWindowLongA(list, GWL_STYLE) & LVS_TYPEMASK),
               IsWindowEnabled(GetDlgItem(m, B_DELETE)) != 0, IsWindowEnabled(GetDlgItem(m, B_CHANGE)) != 0,
               IsWindowEnabled(GetDlgItem(m, B_SAVE)) != 0,   IsWindowEnabled(GetDlgItem(m, B_RUN)) != 0);
        return 0;
    }
    puts("unknown command");
    return 2;
}
