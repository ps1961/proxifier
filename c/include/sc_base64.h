/*
 * sc_base64.h — minimal base64 encoder (HTTP Basic / proxy auth).
 * C port of the subset of base64.pas used by HTTPProxy.pas.
 */
#ifndef SC_BASE64_H
#define SC_BASE64_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Encode src[0..src_len) into dst as a NUL-terminated base64 string.
 * dst must hold at least ((src_len + 2) / 3) * 4 + 1 bytes.
 * Returns the number of characters written (excluding the NUL). */
size_t sc_base64_encode(const unsigned char *src, size_t src_len, char *dst);

/* Decode NUL-terminated base64 `src` into dst (dst_cap bytes). Whitespace is
 * ignored. Returns the number of bytes written, or (size_t)-1 on overflow or
 * invalid input. */
size_t sc_base64_decode(const char *src, unsigned char *dst, size_t dst_cap);

#ifdef __cplusplus
}
#endif

#endif /* SC_BASE64_H */
