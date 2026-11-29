/*
 * sc_log.c — logging facility (C port of loger.pas)
 */
#if !defined(_WIN32)
#  define _POSIX_C_SOURCE 200112L   /* localtime_r */
#endif
#include "sc_log.h"

#include <stdarg.h>
#include <string.h>
#include <time.h>

static FILE    *g_fp   = NULL;   /* optional log file                 */
static unsigned g_mask = SC_LOG_WARN; /* emitted categories           */

static const char *level_tag(unsigned level)
{
    switch (level) {
    case SC_LOG_INJ:     return "INJ";
    case SC_LOG_CONN:    return "CONN";
    case SC_LOG_SOCKS:   return "SOCKS";
    case SC_LOG_WARN:    return "WARN";
    case SC_LOG_PLUGIN:  return "PLUGIN";
    case SC_LOG_DEBUG:   return "DEBUG";
    case SC_LOG_FREECAP: return "APP";
    case SC_LOG_MEM:     return "MEM";
    default:             return "LOG";
    }
}

void sc_log_open(const char *file_path, unsigned mask)
{
    g_mask = mask;
    if (file_path && file_path[0]) {
        g_fp = fopen(file_path, "a");
        /* Fall back to stderr silently if the file cannot be opened. */
    }
}

void sc_log_close(void)
{
    if (g_fp) {
        fclose(g_fp);
        g_fp = NULL;
    }
}

void sc_log_set_mask(unsigned mask)
{
    g_mask = mask;
}

void sc_log(unsigned level, const char *fmt, ...)
{
    FILE   *out;
    va_list ap;
    char    ts[32];
    time_t  now;
    struct tm tmv;

    if ((level & g_mask) == 0)
        return;

    now = time(NULL);
#if defined(_WIN32)
    localtime_s(&tmv, &now);
#else
    localtime_r(&now, &tmv);
#endif
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tmv);

    out = g_fp ? g_fp : stderr;

    fprintf(out, "%s [%-6s] ", ts, level_tag(level));
    va_start(ap, fmt);
    vfprintf(out, fmt, ap);
    va_end(ap);
    fputc('\n', out);
    fflush(out);
}
