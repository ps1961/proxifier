/* resource.h — control/command IDs for the SockCap GUI. */
#ifndef SC_GUI_RESOURCE_H
#define SC_GUI_RESOURCE_H

/* dialogs and menu */
#define IDD_SETTINGS          100   /* proxy chain / settings */
#define IDD_PROXY             101   /* one proxy server */
#define IDD_CONTROL           102   /* main window: profile list */
#define IDD_PROFILE           103   /* new / change profile */
#define IDR_MAINMENU          200

/* settings dialog */
#define IDC_LIST              1001
#define IDC_ADD               1002
#define IDC_EDIT              1003
#define IDC_REMOVE            1004
#define IDC_UP                1005
#define IDC_DOWN              1006
#define IDC_TIMEOUT           1007
#define IDC_LOGLEVEL          1008
#define IDC_RESOLVE           1011

/* proxy edit dialog */
#define IDC_SERVER            1100
#define IDC_PORT              1101
#define IDC_VERSION           1102
#define IDC_INUSE             1103
#define IDC_AUTH              1104
#define IDC_LOGIN             1105
#define IDC_PASSWORD          1106
#define IDC_IDENT             1107
#define IDC_NTLM              1108
#define IDC_DOMAIN            1109

/* main window (profile list) */
#define IDC_PLIST             2001
#define IDC_BTN_NEW           2002
#define IDC_BTN_DELETE        2003
#define IDC_BTN_CHANGE        2004
#define IDC_BTN_SAVEPROF      2005
#define IDC_BTN_RUN           2006

/* profile dialog */
#define IDC_PNAME             2101
#define IDC_PPATH             2102
#define IDC_PBROWSE           2103
#define IDC_PARGS             2104
#define IDC_PDIR              2105
#define IDC_PDIRBROWSE        2106

/* menu commands */
#define IDM_NEW               3001
#define IDM_DELETE            3002
#define IDM_CHANGE            3003
#define IDM_SAVE              3004
#define IDM_RUN               3005
#define IDM_SETTINGS          3006
#define IDM_EXIT              3007
#define IDM_VIEW_LARGE        3011
#define IDM_VIEW_SMALL        3012
#define IDM_VIEW_LIST         3013
#define IDM_VIEW_DETAILS      3014
#define IDM_ABOUT             3021

#endif
