/*
 * sc_socks5.c — SOCKS5 client (RFC 1928 + RFC 1929 user/pass auth).
 * C port of Socks5Proxy.pas: CONNECT, BIND and UDP ASSOCIATE.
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
#define S5_CMD_BIND       0x02
#define S5_CMD_UDP        0x03
#define S5_RSV            0x00
#define S5_ATYP_IP4       0x01
#define S5_ATYP_DOMAIN    0x03
#define S5_ATYP_IP6       0x04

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

/* Method negotiation and (if selected) user/password authentication. */
int sc_socks5_negotiate(sc_socket_t s, const sc_proxy_item *px, int timeout_ms)
{
    unsigned char buf[3], rep[2];
    int use_auth = px->auth && px->login[0];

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
        return 0;
    case S5_AUTH_PASS:
        return s5_do_auth(s, px, timeout_ms);
    case S5_AUTH_GSSAPI:
        sc_log(SC_LOG_WARN, "SOCKS5 GSSAPI requested (not supported)");
        return -1;
    case S5_AUTH_NO_METHOD:
    default:
        sc_log(SC_LOG_WARN, "SOCKS5 no acceptable auth methods");
        return -1;
    }
}

/* Send "VER CMD RSV ATYP ADDR PORT". host is an IPv4 literal or a domain name. */
static int s5_send_request(sc_socket_t s, int cmd, const char *host,
                           uint16_t port, int timeout_ms)
{
    unsigned char buf[4 + 1 + SC_MAX_HOST + 2];
    size_t i = 0;
    uint16_t pn;
    uint32_t ip_net;

    buf[i++] = S5_VER;
    buf[i++] = (unsigned char)cmd;
    buf[i++] = S5_RSV;

    if (sc_parse_ipv4(host, &ip_net) == 0) {
        buf[i++] = S5_ATYP_IP4;
        memcpy(buf + i, &ip_net, 4); i += 4;
    } else {
        size_t hlen = strlen(host);
        if (hlen == 0 || hlen > 255) {
            sc_log(SC_LOG_WARN, "SOCKS5: bad destination hostname length");
            return -1;
        }
        buf[i++] = S5_ATYP_DOMAIN;
        buf[i++] = (unsigned char)hlen;
        memcpy(buf + i, host, hlen); i += hlen;
    }
    pn = htons(port);
    memcpy(buf + i, &pn, 2); i += 2;

    return sc_send_all(s, buf, i, timeout_ms);
}

/* Read one reply "VER REP RSV ATYP BND.ADDR BND.PORT" into ep. Returns the REP
 * code (0 = success), or -1 on an I/O or framing error. The bound address is
 * always consumed so the stream stays aligned even for failure replies. */
static int s5_read_reply(sc_socket_t s, sc_endpoint *ep, int timeout_ms)
{
    unsigned char h[4], a[SC_MAX_HOST + 2];
    uint16_t pn;

    if (ep) { ep->host[0] = '\0'; ep->port = 0; }

    if (sc_recv_all(s, h, 4, timeout_ms) != 4)
        return -1;
    if (h[0] != S5_VER) {
        sc_log(SC_LOG_SOCKS, "SOCKS5 bad version in reply: %d", h[0]);
        return -1;
    }

    switch (h[3]) {
    case S5_ATYP_IP4:
        if (sc_recv_all(s, a, 4 + 2, timeout_ms) != 6) return -1;
        if (ep) {
            uint32_t ip;
            memcpy(&ip, a, 4);
            sc_ip_str(ip, ep->host, sizeof(ep->host));
        }
        memcpy(&pn, a + 4, 2);
        break;
    case S5_ATYP_IP6:
        if (sc_recv_all(s, a, 16 + 2, timeout_ms) != 18) return -1;
        if (ep) inet_ntop(AF_INET6, a, ep->host, sizeof(ep->host));
        memcpy(&pn, a + 16, 2);
        break;
    case S5_ATYP_DOMAIN: {
        unsigned char n;
        if (sc_recv_all(s, &n, 1, timeout_ms) != 1) return -1;
        if (sc_recv_all(s, a, (size_t)n + 2, timeout_ms) != (int)n + 2) return -1;
        if (ep) { memcpy(ep->host, a, n); ep->host[n] = '\0'; }
        memcpy(&pn, a + n, 2);
        break;
    }
    default:
        sc_log(SC_LOG_WARN, "SOCKS5 unexpected bound ATYP %d", h[3]);
        return -1;
    }

    if (ep) ep->port = ntohs(pn);
    return h[1];
}

/* ------------------------------------------------------------- CONNECT */

int sc_socks5_connect(sc_socket_t s, const sc_proxy_item *px,
                      const char *dest_host, uint16_t dest_port, int timeout_ms)
{
    int rep;

    if (sc_socks5_negotiate(s, px, timeout_ms) != 0)
        return -1;

    sc_log(SC_LOG_SOCKS, "SOCKS5 CONNECT -> %s:%u", dest_host, dest_port);
    if (s5_send_request(s, S5_CMD_CONNECT, dest_host, dest_port, timeout_ms) != 0)
        return -1;

    rep = s5_read_reply(s, NULL, timeout_ms);
    if (rep != 0) {
        if (rep > 0)
            sc_log(SC_LOG_SOCKS, "SOCKS5 connect failed: %s", s5_reply_text((unsigned char)rep));
        return -1;
    }
    sc_log(SC_LOG_SOCKS, "SOCKS5 connection established");
    return 0;
}

/* ---------------------------------------------------------------- BIND */

int sc_socks5_bind(sc_socket_t s, const sc_proxy_item *px,
                   const char *peer_host, uint16_t peer_port,
                   sc_endpoint *listen_ep, int timeout_ms)
{
    int rep;

    if (sc_socks5_negotiate(s, px, timeout_ms) != 0)
        return -1;

    sc_log(SC_LOG_SOCKS, "SOCKS5 BIND (expecting peer %s:%u)", peer_host, peer_port);
    if (s5_send_request(s, S5_CMD_BIND, peer_host, peer_port, timeout_ms) != 0)
        return -1;

    rep = s5_read_reply(s, listen_ep, timeout_ms);
    if (rep != 0) {
        if (rep > 0)
            sc_log(SC_LOG_SOCKS, "SOCKS5 bind failed: %s", s5_reply_text((unsigned char)rep));
        return -1;
    }
    sc_log(SC_LOG_SOCKS, "SOCKS5 bind: proxy listening at %s:%u",
           listen_ep ? listen_ep->host : "?", listen_ep ? listen_ep->port : 0);
    return 0;
}

int sc_socks5_bind_wait(sc_socket_t s, sc_endpoint *peer_ep, int timeout_ms)
{
    int rep = s5_read_reply(s, peer_ep, timeout_ms);
    if (rep != 0) {
        if (rep > 0)
            sc_log(SC_LOG_SOCKS, "SOCKS5 bind: incoming connection failed: %s",
                   s5_reply_text((unsigned char)rep));
        return -1;
    }
    sc_log(SC_LOG_SOCKS, "SOCKS5 bind: peer connected from %s:%u",
           peer_ep ? peer_ep->host : "?", peer_ep ? peer_ep->port : 0);
    return 0;
}

/* -------------------------------------------------------- UDP ASSOCIATE */

int sc_socks5_udp_associate(sc_socket_t s, const sc_proxy_item *px,
                            const char *client_host, uint16_t client_port,
                            sc_endpoint *relay, int timeout_ms)
{
    int rep;

    if (sc_socks5_negotiate(s, px, timeout_ms) != 0)
        return -1;

    sc_log(SC_LOG_SOCKS, "SOCKS5 UDP ASSOCIATE (client %s:%u)", client_host, client_port);
    if (s5_send_request(s, S5_CMD_UDP, client_host, client_port, timeout_ms) != 0)
        return -1;

    rep = s5_read_reply(s, relay, timeout_ms);
    if (rep != 0) {
        if (rep > 0)
            sc_log(SC_LOG_SOCKS, "SOCKS5 UDP association failed: %s",
                   s5_reply_text((unsigned char)rep));
        return -1;
    }
    sc_log(SC_LOG_SOCKS, "SOCKS5 UDP association ok, relay %s:%u",
           relay ? relay->host : "?", relay ? relay->port : 0);
    return 0;
}
