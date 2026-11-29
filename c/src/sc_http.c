/*
 * sc_http.c — HTTP CONNECT tunnel client (RFC 2817).
 * C port of HTTPProxy.pas, with Basic and NTLMv1 proxy authentication.
 */
#include "sc_proxy.h"
#include "sc_base64.h"
#include "sc_ntlm.h"
#include "sc_log.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

static int ci_ncmp(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb)
            return ca - cb;
    }
    return 0;
}

/* Read an HTTP response header block (up to and including CRLFCRLF) into buf,
 * one byte at a time so that nothing past the blank line is consumed: after a
 * 2xx to CONNECT, the next bytes on the socket belong to the tunnel (servers
 * that speak first, e.g. SSH/SMTP/FTP, may already have sent data).
 * Returns the status code, or -1 on error. */
static int read_http_headers(sc_socket_t s, char *buf, size_t cap,
                             int timeout_ms)
{
    size_t got = 0;
    char *p;

    while (got + 1 < cap) {
        if (sc_recv_all(s, buf + got, 1, timeout_ms) != 1)
            return -1;
        got++;
        buf[got] = '\0';
        if (got >= 4 && memcmp(buf + got - 4, "\r\n\r\n", 4) == 0)
            break;
    }
    if (got < 4 || memcmp(buf + got - 4, "\r\n\r\n", 4) != 0)
        return -1;                      /* header too large / truncated */

    /* Parse "HTTP/1.x <code>". */
    p = strchr(buf, ' ');
    if (!p)
        return -1;
    return atoi(p + 1);
}

/* Discard the body of a (non-tunnel) response, per its Content-Length, so the
 * next response on a keep-alive connection starts at a header. */
static void drain_body(sc_socket_t s, const char *hdrs, int timeout_ms);

/* Case-insensitive search for a header value; copies it (one line) to out. */
static int find_header(const char *buf, const char *name, char *out, size_t cap)
{
    const char *p = buf;
    size_t nlen = strlen(name);

    while (*p) {
        const char *eol = strstr(p, "\r\n");
        size_t linelen = eol ? (size_t)(eol - p) : strlen(p);
        if (linelen > nlen && ci_ncmp(p, name, nlen) == 0 &&
            p[nlen] == ':') {
            const char *v = p + nlen + 1;
            size_t i = 0;
            while (*v == ' ' || *v == '\t') v++;
            while (v < p + linelen && i + 1 < cap)
                out[i++] = *v++;
            out[i] = '\0';
            return 0;
        }
        if (!eol)
            break;
        p = eol + 2;
    }
    return -1;
}

static void drain_body(sc_socket_t s, const char *hdrs, int timeout_ms)
{
    char val[32];
    long n;
    char junk[512];

    if (find_header(hdrs, "Content-Length", val, sizeof(val)) != 0)
        return;
    n = atol(val);
    while (n > 0) {
        size_t chunk = (n > (long)sizeof(junk)) ? sizeof(junk) : (size_t)n;
        if (sc_recv_all(s, junk, chunk, timeout_ms) != (int)chunk)
            return;
        n -= (long)chunk;
    }
}

/* Build the "Proxy-Authorization: Basic ..." header (or empty). */
static void basic_header(const sc_proxy_item *px, char *out, size_t cap)
{
    char raw[SC_MAX_USER + SC_MAX_PASS + 2];
    char enc[((SC_MAX_USER + SC_MAX_PASS + 2 + 2) / 3) * 4 + 1];
    int  rawlen;

    out[0] = '\0';
    if (!(px->auth && px->login[0]))
        return;
    rawlen = snprintf(raw, sizeof(raw), "%s:%s", px->login, px->password);
    sc_base64_encode((const unsigned char *)raw, (size_t)rawlen, enc);
    snprintf(out, cap, "Proxy-Authorization: Basic %s\r\n", enc);
}

static int send_connect(sc_socket_t s, const char *host, uint16_t port,
                        const char *auth_hdr, int timeout_ms)
{
    char req[2048];
    int n = snprintf(req, sizeof(req),
                     "CONNECT %s:%u HTTP/1.1\r\n"
                     "Host: %s:%u\r\n"
                     "Proxy-Connection: keep-alive\r\n"
                     "%s"
                     "\r\n",
                     host, port, host, port, auth_hdr ? auth_hdr : "");
    if (n <= 0 || n >= (int)sizeof(req))
        return -1;
    return sc_send_all(s, req, (size_t)n, timeout_ms);
}

static int http_connect_ntlm(sc_socket_t s, const sc_proxy_item *px,
                             const char *host, uint16_t port, int timeout_ms)
{
    unsigned char msg[1024];
    char enc[1500];
    char hdr[1600];
    char resp[4096];
    char authval[2048];
    unsigned char challenge[8];
    unsigned char t2[1024];
    size_t mlen, t2len;
    int code;

    /* Step 1: type-1 negotiate. */
    mlen = sc_ntlm_type1(msg, sizeof(msg));
    sc_base64_encode(msg, mlen, enc);
    snprintf(hdr, sizeof(hdr), "Proxy-Authorization: NTLM %s\r\n", enc);
    if (send_connect(s, host, port, hdr, timeout_ms) != 0)
        return -1;

    code = read_http_headers(s, resp, sizeof(resp), timeout_ms);
    sc_log(SC_LOG_SOCKS, "HTTP/NTLM step1 -> %d", code);
    if (code >= 200 && code < 300)
        return 0;                      /* no auth actually required */
    if (code != 407)
        return -1;
    drain_body(s, resp, timeout_ms);   /* keep-alive: skip the error page */

    /* Step 2: read the server's type-2 challenge. */
    if (find_header(resp, "Proxy-Authenticate", authval, sizeof(authval)) != 0)
        return -1;
    {
        char *sp = strchr(authval, ' ');          /* skip "NTLM " */
        const char *b64 = sp ? sp + 1 : authval;
        t2len = sc_base64_decode(b64, t2, sizeof(t2));
        if (t2len == (size_t)-1 ||
            sc_ntlm_parse_type2(t2, t2len, challenge) != 0)
            return -1;
    }

    /* Step 3: type-3 authenticate. */
    mlen = sc_ntlm_type3(px->domain, "", px->login, px->password,
                         challenge, msg, sizeof(msg));
    if (mlen == 0)
        return -1;
    sc_base64_encode(msg, mlen, enc);
    snprintf(hdr, sizeof(hdr), "Proxy-Authorization: NTLM %s\r\n", enc);
    if (send_connect(s, host, port, hdr, timeout_ms) != 0)
        return -1;

    code = read_http_headers(s, resp, sizeof(resp), timeout_ms);
    sc_log(SC_LOG_SOCKS, "HTTP/NTLM step3 -> %d", code);
    return (code >= 200 && code < 300) ? 0 : -1;
}

int sc_http_connect(sc_socket_t s, const sc_proxy_item *px,
                    const char *dest_host, uint16_t dest_port, int timeout_ms)
{
    char auth_hdr[800];
    char resp[2048];
    int  code;

    sc_log(SC_LOG_SOCKS, "HTTP CONNECT -> %s:%u via %s:%d",
           dest_host, dest_port, px->server, px->port);

    if (px->auth && px->ntlm)
        return http_connect_ntlm(s, px, dest_host, dest_port, timeout_ms);

    basic_header(px, auth_hdr, sizeof(auth_hdr));
    if (send_connect(s, dest_host, dest_port, auth_hdr, timeout_ms) != 0)
        return -1;

    code = read_http_headers(s, resp, sizeof(resp), timeout_ms);
    if (code < 0) {
        sc_log(SC_LOG_SOCKS, "HTTP proxy: no/garbled reply");
        return -1;
    }
    sc_log(SC_LOG_SOCKS, "HTTP proxy response code %d", code);
    if (code >= 200 && code < 300) {
        sc_log(SC_LOG_SOCKS, "HTTP tunnel established");
        return 0;
    }
    return -1;
}
