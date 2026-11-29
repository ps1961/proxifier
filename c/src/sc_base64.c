/*
 * sc_base64.c — minimal base64 encoder.
 */
#include "sc_base64.h"

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t sc_base64_encode(const unsigned char *src, size_t src_len, char *dst)
{
    size_t i, o = 0;

    for (i = 0; i + 2 < src_len; i += 3) {
        unsigned v = (src[i] << 16) | (src[i + 1] << 8) | src[i + 2];
        dst[o++] = B64[(v >> 18) & 0x3F];
        dst[o++] = B64[(v >> 12) & 0x3F];
        dst[o++] = B64[(v >> 6)  & 0x3F];
        dst[o++] = B64[v & 0x3F];
    }

    if (i < src_len) {
        unsigned v = src[i] << 16;
        int rem = (int)(src_len - i); /* 1 or 2 */
        if (rem == 2)
            v |= src[i + 1] << 8;
        dst[o++] = B64[(v >> 18) & 0x3F];
        dst[o++] = B64[(v >> 12) & 0x3F];
        dst[o++] = (rem == 2) ? B64[(v >> 6) & 0x3F] : '=';
        dst[o++] = '=';
    }

    dst[o] = '\0';
    return o;
}

static int b64_val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

size_t sc_base64_decode(const char *src, unsigned char *dst, size_t dst_cap)
{
    unsigned acc = 0;
    int bits = 0;
    size_t o = 0;

    for (; *src; ++src) {
        int v;
        if (*src == '=' || *src == ' ' || *src == '\r' ||
            *src == '\n' || *src == '\t')
            continue;
        v = b64_val((unsigned char)*src);
        if (v < 0)
            return (size_t)-1;
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= dst_cap)
                return (size_t)-1;
            dst[o++] = (unsigned char)((acc >> bits) & 0xFF);
        }
    }
    return o;
}
