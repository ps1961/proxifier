/*
 * sc_profiles.c — program profiles: list operations and INI persistence.
 */
#include "sc_profiles.h"
#include "sc_log.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <windows.h>
#endif

/* ----------------------------------------------------------------- helpers */

static char *trim(char *s)
{
    char *e;
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s == '\0')
        return s;
    e = s + strlen(s) - 1;
    while (e > s && isspace((unsigned char)*e)) *e-- = '\0';
    return s;
}

static int ci_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b)
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
    return *a == *b;
}

static int has_control(const char *s)
{
    for (; *s; ++s)
        if ((unsigned char)*s < 0x20)
            return 1;
    return 0;
}

/* Copy src into a fixed field, trimmed; returns 0, or -1 if it does not fit. */
static int set_field(char *dst, size_t cap, const char *src)
{
    char tmp[SC_PROFILE_ARGS + 16];
    char *t;
    if (strlen(src) >= sizeof(tmp))
        return -1;
    strcpy(tmp, src);
    t = trim(tmp);
    if (strlen(t) >= cap)
        return -1;
    strcpy(dst, t);
    return 0;
}

/* ------------------------------------------------------------------ public */

void sc_profiles_init(sc_profiles *ps)
{
    if (!ps)
        return;
    memset(ps, 0, sizeof(*ps));
    ps->view = SC_VIEW_LARGE;
}

int sc_profiles_find(const sc_profiles *ps, const char *name)
{
    int i;
    if (!ps || !name)
        return -1;
    for (i = 0; i < ps->count; ++i)
        if (ci_equal(ps->items[i].name, name))
            return i;
    return -1;
}

int sc_profile_valid(const sc_profile *p)
{
    char tmp[SC_PROFILE_PATH];
    if (!p)
        return 0;
    if (has_control(p->name) || has_control(p->path) ||
        has_control(p->args) || has_control(p->workdir))
        return 0;
    strcpy(tmp, p->name);
    if (*trim(tmp) == '\0')
        return 0;
    strcpy(tmp, p->path);
    if (*trim(tmp) == '\0')
        return 0;
    return 1;
}

/* Normalised copy (trimmed fields) of p, or -1 if invalid. */
static int normalise(sc_profile *out, const sc_profile *p)
{
    if (!sc_profile_valid(p))
        return -1;
    memset(out, 0, sizeof(*out));
    if (set_field(out->name, sizeof(out->name), p->name) ||
        set_field(out->path, sizeof(out->path), p->path) ||
        set_field(out->args, sizeof(out->args), p->args) ||
        set_field(out->workdir, sizeof(out->workdir), p->workdir))
        return -1;
    return 0;
}

int sc_profiles_add(sc_profiles *ps, const sc_profile *p)
{
    sc_profile n;
    if (!ps || ps->count >= SC_MAX_PROFILES || normalise(&n, p) != 0)
        return -1;
    if (sc_profiles_find(ps, n.name) >= 0)
        return -2;
    ps->items[ps->count] = n;
    return ps->count++;
}

int sc_profiles_update(sc_profiles *ps, int idx, const sc_profile *p)
{
    sc_profile n;
    int other;
    if (!ps || idx < 0 || idx >= ps->count || normalise(&n, p) != 0)
        return -1;
    other = sc_profiles_find(ps, n.name);
    if (other >= 0 && other != idx)
        return -2;
    ps->items[idx] = n;
    return 0;
}

int sc_profiles_remove(sc_profiles *ps, int idx)
{
    int i;
    if (!ps || idx < 0 || idx >= ps->count)
        return -1;
    for (i = idx; i + 1 < ps->count; ++i)
        ps->items[i] = ps->items[i + 1];
    ps->count--;
    memset(&ps->items[ps->count], 0, sizeof(ps->items[0]));
    return 0;
}

void sc_profile_default_name(const char *path, char *out, size_t cap)
{
    const char *base = path, *p, *dot;
    size_t n;
    if (!out || cap == 0)
        return;
    out[0] = '\0';
    if (!path)
        return;
    for (p = path; *p; ++p)
        if (*p == '\\' || *p == '/')
            base = p + 1;
    dot = strrchr(base, '.');
    n = (dot && dot != base) ? (size_t)(dot - base) : strlen(base);
    if (n >= cap)
        n = cap - 1;
    memcpy(out, base, n);
    out[n] = '\0';
}

size_t sc_profile_cmdline(const sc_profile *p, char *out, size_t cap)
{
    int n;
    if (!p || !out)
        return 0;
    if (p->args[0])
        n = snprintf(out, cap, "\"%s\" %s", p->path, p->args);
    else
        n = snprintf(out, cap, "\"%s\"", p->path);
    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

/* ------------------------------------------------------------ persistence */

static const char *view_name(int v)
{
    switch (v) {
    case SC_VIEW_SMALL:   return "small";
    case SC_VIEW_LIST:    return "list";
    case SC_VIEW_DETAILS: return "details";
    default:              return "large";
    }
}

static int view_from(const char *s)
{
    if (ci_equal(s, "small"))   return SC_VIEW_SMALL;
    if (ci_equal(s, "list"))    return SC_VIEW_LIST;
    if (ci_equal(s, "details")) return SC_VIEW_DETAILS;
    return SC_VIEW_LARGE;
}

int sc_profiles_save(const sc_profiles *ps, const char *path)
{
    char tmp[1100];
    FILE *fp;
    int i, ok;

    if (!ps || !path || strlen(path) + 5 >= sizeof(tmp))
        return -1;
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    fp = fopen(tmp, "w");
    if (!fp) {
        sc_log(SC_LOG_WARN, "sc_profiles_save: cannot write '%s'", tmp);
        return -1;
    }

    fprintf(fp, "# SockCap profiles (written by SockCap)\n\n");
    fprintf(fp, "[gui]\nview = %s\n", view_name(ps->view));
    for (i = 0; i < ps->count; ++i) {
        const sc_profile *p = &ps->items[i];
        fprintf(fp, "\n[profile]\n");
        fprintf(fp, "name    = %s\n", p->name);
        fprintf(fp, "path    = %s\n", p->path);
        fprintf(fp, "args    = %s\n", p->args);
        fprintf(fp, "workdir = %s\n", p->workdir);
    }
    ok = (fflush(fp) == 0) & (ferror(fp) == 0);
    if (fclose(fp) != 0)
        ok = 0;
    if (!ok) {
        remove(tmp);
        return -1;
    }

#if defined(_WIN32)
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) {
        remove(tmp);
        return -1;
    }
#else
    if (rename(tmp, path) != 0) {
        remove(tmp);
        return -1;
    }
#endif
    return 0;
}

int sc_profiles_load(sc_profiles *ps, const char *path)
{
    FILE *fp;
    char line[SC_PROFILE_ARGS + 64];
    enum { S_NONE, S_GUI, S_PROFILE } section = S_NONE;
    sc_profile cur;
    int have = 0, bad = 0;

    if (!ps || !path)
        return -1;
    sc_profiles_init(ps);
    fp = fopen(path, "r");
    if (!fp)
        return -1;
    memset(&cur, 0, sizeof(cur));

#define FLUSH() do { \
        if (have) { \
            int rc_ = bad ? -1 : sc_profiles_add(ps, &cur); \
            if (rc_ == -2)      sc_log(SC_LOG_WARN, "profiles: duplicate name '%s' skipped", cur.name); \
            else if (rc_ < 0)   sc_log(SC_LOG_WARN, "profiles: invalid or oversized profile skipped"); \
            memset(&cur, 0, sizeof(cur)); have = 0; bad = 0; \
        } } while (0)

    while (fgets(line, sizeof(line), fp)) {
        char *s = trim(line), *eq, *key, *val;

        if (*s == '\0' || *s == ';' || *s == '#')
            continue;
        if (*s == '[') {
            char *end = strchr(s, ']');
            if (end) *end = '\0';
            s++;
            FLUSH();
            if      (ci_equal(s, "profile")) { section = S_PROFILE; have = 1; }
            else if (ci_equal(s, "gui"))     section = S_GUI;
            else                             section = S_NONE;
            continue;
        }
        eq = strchr(s, '=');
        if (!eq)
            continue;
        *eq = '\0';
        key = trim(s);
        val = trim(eq + 1);

        if (section == S_GUI) {
            if (ci_equal(key, "view")) ps->view = view_from(val);
        } else if (section == S_PROFILE) {
            char *dst = NULL;
            size_t cap = 0;
            if      (ci_equal(key, "name"))    { dst = cur.name;    cap = sizeof(cur.name); }
            else if (ci_equal(key, "path"))    { dst = cur.path;    cap = sizeof(cur.path); }
            else if (ci_equal(key, "args"))    { dst = cur.args;    cap = sizeof(cur.args); }
            else if (ci_equal(key, "workdir")) { dst = cur.workdir; cap = sizeof(cur.workdir); }
            if (dst) {
                if (strlen(val) >= cap)        /* never run a silently truncated path */
                    bad = 1;
                else
                    strcpy(dst, val);
            }
        }
    }
    FLUSH();
#undef FLUSH
    fclose(fp);
    return 0;
}
