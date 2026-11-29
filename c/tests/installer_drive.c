/*
 * installer_drive.c — drives the NSIS installer / uninstaller window by window messages (language independent: it
 * uses control ids only). Used by tests/win_installer_check.py.
 *
 *   installer_drive state              one line: edit=<path field or -> b1=<0|1> b2=<0|1> b3=<0|1>  (NO WINDOW, exit 1)
 *   installer_drive click <id>         BM_CLICK on a control of the wizard (1 Next/Install/Close, 2 Cancel, 3 Back)
 *   installer_drive settext <id> <s>   WM_SETTEXT on a control of the current page (1019 = install folder)
 *
 * b1/b2/b3 = enabled state of the Next/Cancel/Back buttons. The wizard is a "#32770" window titled "...SockCap...".
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static HWND top;

static BOOL CALLBACK find(HWND h, LPARAM l)
{
    char t[256], c[64];
    (void)l;
    GetClassNameA(h, c, sizeof(c));
    GetWindowTextA(h, t, sizeof(t));
    if (IsWindowVisible(h) && !strcmp(c, "#32770") && strstr(t, "SockCap")) {
        top = h;
        return FALSE;
    }
    return TRUE;
}

/* the control is on the wizard itself (buttons) or on its inner page dialog */
static HWND ctl(int id)
{
    HWND b = GetDlgItem(top, id), pg;
    if (b)
        return b;
    pg = FindWindowExA(top, NULL, "#32770", NULL);
    return pg ? GetDlgItem(pg, id) : NULL;
}

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "state";
    int i;

    for (i = 0; i < 30 && !top; ++i) {
        EnumWindows(find, 0);
        if (!top)
            Sleep(100);
    }
    if (!top) {
        puts("NO WINDOW");
        return 1;
    }

    if (!strcmp(cmd, "state")) {
        char path[520] = "-";
        HWND e = ctl(1019), b1 = ctl(1), b2 = ctl(2), b3 = ctl(3);
        if (e)   /* GetWindowText does not read another process' edit control */
            SendMessageA(e, WM_GETTEXT, sizeof(path), (LPARAM)path);
        printf("edit=%s b1=%d b2=%d b3=%d\n", path,
               b1 && IsWindowEnabled(b1), b2 && IsWindowEnabled(b2), b3 && IsWindowEnabled(b3));
        return 0;
    }
    if (!strcmp(cmd, "click") && argc > 2) {
        HWND b = ctl(atoi(argv[2]));
        if (!b) { puts("no control"); return 1; }
        PostMessageA(b, BM_CLICK, 0, 0);
        return 0;
    }
    if (!strcmp(cmd, "settext") && argc > 3) {
        HWND e = ctl(atoi(argv[2]));
        if (!e) { puts("no control"); return 1; }
        SendMessageA(e, WM_SETTEXT, 0, (LPARAM)argv[3]);
        return 0;
    }
    puts("usage: state | click <id> | settext <id> <text>");
    return 2;
}
