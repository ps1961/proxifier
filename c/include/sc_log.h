/*
 * sc_log.h — logging facility
 *
 * C port of FreeCap/SockCap loger.pas + cfg.pas log levels.
 * Original (c) 2003-2005 Max Artemev (Bert Raccoon), MC NTT.
 */
#ifndef SC_LOG_H
#define SC_LOG_H

#include <stdio.h>

/* Log level bitmask — mirrors cfg.pas LOG_LEVEL_* constants. */
#define SC_LOG_NONE    0x00000000u
#define SC_LOG_INJ     0x00000001u  /* injection / hooking      */
#define SC_LOG_CONN    0x00000002u  /* connection bookkeeping   */
#define SC_LOG_SOCKS   0x00000004u  /* SOCKS/HTTP protocol      */
#define SC_LOG_WARN    0x00000008u  /* warnings & errors        */
#define SC_LOG_PLUGIN  0x00000010u  /* plugins                  */
#define SC_LOG_DEBUG   0x00000020u  /* debug spew               */
#define SC_LOG_FREECAP 0x00000040u  /* app lifecycle            */
#define SC_LOG_MEM     0x00000080u  /* allocations              */
#define SC_LOG_ALL     0xFFFFFFFFu

#ifdef __cplusplus
extern "C" {
#endif

/* Open the log. file_path may be NULL/"" to log to stderr only.
 * mask selects which SC_LOG_* categories are emitted. */
void sc_log_open(const char *file_path, unsigned mask);

/* Close the log file (stderr is never closed). */
void sc_log_close(void);

/* Change the active category mask at runtime. */
void sc_log_set_mask(unsigned mask);

/* printf-style logging; the line is emitted only if (level & mask) != 0. */
void sc_log(unsigned level, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;

#ifdef __cplusplus
}
#endif

#endif /* SC_LOG_H */
