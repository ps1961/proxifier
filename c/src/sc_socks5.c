/*
 * sc_socks5.c — SOCKS5 client handshake (RFC 1928 + RFC 1929 user/pass auth).
 * C port of Socks5Proxy.pas (CONNECT path).
 */
#include "sc_proxy.h"
#include "sc_log.h"

#include <string.h>

/* Method/version constants (RFC 1928). */
#define S5_VER            0x05
#define S5_AUTH_NONE      0x00
#define S5_AUTH_GSSAPI    0x01
#define S5_AUTH_PASS      0x02
#define S5_AUTH_NO_METHOD 0xFF

#define S5_CMD_CONNECT    0x01
#define S5_RSV            0x00
#define S5_ATYP_IP4       0x01
#define S5_ATYP_DOMAIN    0x03

static const char *s5_reply_text(unsigned char rep)
{
    switch (rep) {
    case 0x00: return "succeeded";
    case 0x01: return "general SOCKS server failure";
    case 0x02: return "connection not allowed by ruleset";
    case 0x03: return "network unreachable";
    case 0x04: return "host unreachable";
    case 0x05: return "connection refused";
    case 0x06: return "TTL expired";
    case 0x07: return "command not supported";
    case 0x08: return "address type not supported";
    default:   return "unknown";
    }
}

/* True if host is a dotted-quad literal (IPv4), false if it should be sent
 * as a domain name for remote resolution. */
static int is_ipv4_literal(const char *host, uint32_t *out_net)
{
    uint32_t a = inet_addr(host);
    if (a == INADDR_NONE)
        return 0;
    *out_net = a;
    return 1;
}

static int s5_do_auth(sc_socket_t s, const sc_proxy_item *px, int timeout_ms)
{
    unsigned char buf[1 + 1 + SC_MAX_USER + 1 + SC_MAX_PASS];
    size_t ulen = strlen(px->login);
    size_t plen = strlen(px->password);
    size_t i = 0;
    unsigned char rep[2];

    if (ulen > 255 || plen > 255) {
        sc_log(SC_LOG_WARN, "SOCKS5 auth: credentials too long");
        return -1;
    }

    buf[i++] = 0x01;                 /* auth subnegotiation version */
    buf[i++] = (unsigned char)ulen;
    memcpy(buf + i, px->login, ulen); i += ulen;
    buf[i++] = (unsigned char)plen;
    memcpy(buf + i, px->password, plen); i += plen;

    sc_log(SC_LOG_SOCKS, "SOCKS5 doing login for '%s'", px->login);
    if (sc_send_all(s, buf, i, timeout_ms) != 0)
        return -1;
    if (sc_recv_all(s, rep, 2, timeout_ms) != 2)
        return -1;

    if (rep[1] != 0x00) {
        sc_log(SC_LOG_SOCKS, "SOCKS5 login rejected");
        return -1;
    }
    sc_log(SC_LOG_SOCKS, "SOCKS5 login succeeded");
    return 0;
}

int sc_socks5_connect(sc_socket_t s, const sc_proxy_item *px,
                      const char *dest_host, uint16_t dest_port, int timeout_ms)
{
    unsigned char buf[4 + 1 + SC_MAX_HOST + 2];
    unsigned char rep[4 + 16 + 2];
    size_t i;
    uint16_t pn;
    uint32_t ip_net;
    int use_auth = px->auth && px->login[0];

    /* --- method negotiation --- */
    buf[0] = S5_VER;
    buf[1] = 0x01;                               /* one method offered */
    buf[2] = use_auth ? S5_AUTH_PASS : S5_AUTH_NONE;
    if (sc_send_all(s, buf, 3, timeout_ms) != 0)
        return -1;
    if (sc_recv_all(s, rep, 2, timeout_ms) != 2)
        return -1;

    if (rep[0] != S5_VER) {
        sc_log(SC_LOG_SOCKS, "SOCKS5 bad version in reply: %d", rep[0]);
        return -1;
    }
    switch (rep[1]) {
    case S5_AUTH_NONE:
        sc_log(SC_LOG_SOCKS, "SOCKS5 no authentication required");
        break;
    case S5_AUTH_PASS:
        if (s5_do_auth(s, px, timeout_ms) != 0)
            return -1;
        break;
    case S5_AUTH_GSSAPI:
        sc_log(SC_LOG_WARN, "SOCKS5 GSSAPI requested (not supported)");
        return -1;
    case S5_AUTH_NO_METHOD:
    default:
        sc_log(SC_LOG_WARN, "SOCKS5 no acceptable auth methods");
        return -1;
    }

    /* --- CONNECT request --- */
    i = 0;
    buf[i++] = S5_VER;
    buf[i++] = S5_CMD_CONNECT;
    buf[i++] = S5_RSV;

    if (is_ipv4_literal(dest_host, &ip_net)) {
        buf[i++] = S5_ATYP_IP4;
        memcpy(buf + i, &ip_net, 4); i += 4;
    } else {
        size_t hlen = strlen(dest_host);
        if (hlen > 255) {
            sc_log(SC_LOG_WARN, "SOCKS5 destination hostname too long");
            return -1;
        }
        buf[i++] = S5_ATYP_DOMAIN;
        buf[i++] = (unsigned char)hlen;
        memcpy(buf + i, dest_host, hlen); i += hlen;
    }
    pn = htons(dest_port);
    memcpy(buf + i, &pn, 2); i += 2;

    sc_log(SC_LOG_SOCKS, "SOCKS5 CONNECT -> %s:%u", dest_host, dest_port);
    if (sc_send_all(s, buf, i, timeout_ms) != 0)
        return -1;

    /* Reply header: VER REP RSV ATYP, then a bound address we discard. */
    if (sc_recv_all(s, rep, 4, timeout_ms) != 4)
        return -1;
    if (rep[0] != S5_VER || rep[1] != 0x00) {
        sc_log(SC_LOG_SOCKS, "SOCKS5 connect failed: %s", s5_reply_text(rep[1]));
        return -1;
    }

    /* Consume the bound address so the stream is positioned correctly. */
    switch (rep[3]) {
    case S5_ATYP_IP4:    (void)sc_recv_all(s, rep, 4 + 2, timeout_ms); break;
    case 0x04 /*IP6*/:   (void)sc_recv_all(s, rep, 16 + 2, timeout_ms); break;
    case S5_ATYP_DOMAIN: {
        unsigned char n;
        if (sc_recv_all(s, &n, 1, timeout_ms) != 1) return -1;
        (void)sc_recv_all(s, rep, (size_t)n + 2, timeout_ms);
        break;
    }
    default:
        sc_log(SC_LOG_WARN, "SOCKS5 unexpected bound ATYP %d", rep[3]);
        return -1;
    }

    sc_log(SC_LOG_SOCKS, "SOCKS5 connection established");
    return 0;
}
