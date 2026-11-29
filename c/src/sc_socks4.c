/*
 * sc_socks4.c — SOCKS4 / SOCKS4a client handshake.
 * C port of Socks4Proxy.pas (CONNECT path).
 */
#include "sc_proxy.h"
#include "sc_log.h"

#include <string.h>

#define S4_VER          0x04
#define S4_CMD_CONNECT  0x01
#define S4_REP_GRANTED  0x5A  /* 90 */

static const char *s4_reply_text(unsigned char cd)
{
    switch (cd) {
    case 0x5A: return "request granted";
    case 0x5B: return "request rejected or failed";
    case 0x5C: return "rejected: identd unreachable on client";
    case 0x5D: return "rejected: identd user-id mismatch";
    default:   return "unknown";
    }
}

int sc_socks4_connect(sc_socket_t s, const sc_proxy_item *px,
                      const char *dest_host, uint16_t dest_port, int timeout_ms)
{
    unsigned char buf[9 + SC_MAX_USER + SC_MAX_HOST];
    unsigned char rep[8];
    size_t i = 0;
    uint16_t pn = htons(dest_port);
    uint32_t ip_net = inet_addr(dest_host);
    int is_name = (ip_net == INADDR_NONE);     /* -> SOCKS4a */
    const char *user = (px->auth && px->ident[0]) ? px->ident : "";
    size_t ulen = strlen(user);

    buf[i++] = S4_VER;
    buf[i++] = S4_CMD_CONNECT;
    memcpy(buf + i, &pn, 2); i += 2;           /* DSTPORT */

    if (is_name) {
        /* SOCKS4a: DSTIP = 0.0.0.x (x != 0), hostname after the user id. */
        buf[i++] = 0; buf[i++] = 0; buf[i++] = 0; buf[i++] = 1;
    } else {
        memcpy(buf + i, &ip_net, 4); i += 4;   /* DSTIP */
    }

    if (ulen) { memcpy(buf + i, user, ulen); i += ulen; }
    buf[i++] = 0x00;                           /* USERID terminator */

    if (is_name) {
        size_t hlen = strlen(dest_host);
        memcpy(buf + i, dest_host, hlen); i += hlen;
        buf[i++] = 0x00;                       /* hostname terminator */
    }

    sc_log(SC_LOG_SOCKS, "SOCKS4%s CONNECT -> %s:%u",
           is_name ? "a" : "", dest_host, dest_port);
    if (sc_send_all(s, buf, i, timeout_ms) != 0)
        return -1;
    if (sc_recv_all(s, rep, 8, timeout_ms) != 8)
        return -1;

    if (rep[1] == S4_REP_GRANTED) {
        sc_log(SC_LOG_SOCKS, "SOCKS4 request granted");
        return 0;
    }
    sc_log(SC_LOG_SOCKS, "SOCKS4 failed: %s", s4_reply_text(rep[1]));
    return -1;
}
