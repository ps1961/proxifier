/*
 * sc_profiles.h — program profiles ("socksified" applications).
 *
 * A profile is a saved way to start one program through the proxy chain: a
 * display name, the executable, command-line arguments and a working
 * directory. This is the data model behind the profile list of the GUI (the
 * "SocksCap Control" window of the original SocksCap / FreeCap); it is plain
 * portable C with no Win32 dependency, so it is unit-tested on Linux.
 *
 * File format (INI-like, same style as sockcap.conf; full-line comments only):
 *
 *   [gui]
 *   view = large            ; large | small | list | details
 *
 *   [profile]               ; one block per profile, in list order
 *   name    = CCHAT
 *   path    = C:\Program Files\CChat\cchat.exe
 *   args    = --server example.org
 *   workdir =
 */
#ifndef SC_PROFILES_H
#define SC_PROFILES_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SC_MAX_PROFILES 256
#define SC_PROFILE_NAME 128
#define SC_PROFILE_PATH 520
#define SC_PROFILE_ARGS 1024

typedef struct sc_profile {
    char name[SC_PROFILE_NAME];      /* shown in the list; unique (case-insensitive) */
    char path[SC_PROFILE_PATH];      /* executable                                   */
    char args[SC_PROFILE_ARGS];      /* command-line arguments (may be empty)        */
    char workdir[SC_PROFILE_PATH];   /* working directory (empty = executable's dir) */
} sc_profile;

enum { SC_VIEW_LARGE = 0, SC_VIEW_SMALL = 1, SC_VIEW_LIST = 2, SC_VIEW_DETAILS = 3 };

typedef struct sc_profiles {
    sc_profile items[SC_MAX_PROFILES];
    int        count;
    int        view;                 /* SC_VIEW_* : how the GUI list is shown */
} sc_profiles;

/* Empty set, large-icon view. */
void sc_profiles_init(sc_profiles *ps);

/* Load from path. A missing file is not an error for callers that start empty:
 * returns -1 and leaves ps empty. Invalid or duplicate blocks are skipped with
 * a warning. Returns 0 on success. */
int  sc_profiles_load(sc_profiles *ps, const char *path);

/* Write ps to path (via a temporary file, then replace). Returns 0 on success. */
int  sc_profiles_save(const sc_profiles *ps, const char *path);

/* Index of the profile called name (case-insensitive), or -1. */
int  sc_profiles_find(const sc_profiles *ps, const char *name);

/* Validity: non-empty name and path after trimming, no control characters
 * (a newline would let one field forge another line of the file). */
int  sc_profile_valid(const sc_profile *p);

/* Add: returns the new index, -1 if invalid/full, -2 if the name is taken. */
int  sc_profiles_add(sc_profiles *ps, const sc_profile *p);

/* Replace item idx: 0 on success, -1 bad index/invalid, -2 name used by another item. */
int  sc_profiles_update(sc_profiles *ps, int idx, const sc_profile *p);

/* Remove item idx (later items shift down): 0 on success, -1 bad index. */
int  sc_profiles_remove(sc_profiles *ps, int idx);

/* Suggested profile name for an executable path: "C:\dir\cchat.exe" -> "cchat".
 * Understands both '\' and '/' separators. */
void sc_profile_default_name(const char *path, char *out, size_t cap);

/* Command line for CreateProcess: "path" args  (path always quoted). Returns the
 * length, or 0 if it does not fit in cap. */
size_t sc_profile_cmdline(const sc_profile *p, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* SC_PROFILES_H */
