/*
 * test_core.c — regression tests for the portable proxy core.
 *
 * Handshake tests run the client code against in-process mock proxy servers
 * (fork + socketpair / loopback listener), so no external network is needed.
 * POSIX only (Linux); the Windows-only layer in win/ is not covered here.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE            /* usleep */
#include "sc_base64.h"
#include "sc_bind.h"
#include "sc_config.h"
#include "sc_direct.h"
#include "sc_log.h"
#include "sc_net.h"
#include "sc_ntlm.h"
#include "sc_profiles.h"
#include "sc_proxy.h"
#include "sc_udp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <signal.h>

static int g_runs, g_fails;
#define CHECK(c) do { g_runs++; if (!(c)) { g_fails++; \
    printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* ------------------------------------------------------------------ utils */

static int rd(int fd, void *b, size_t n)
{
    size_t g = 0;
    while (g < n) {
        ssize_t r = recv(fd, (char *)b + g, n - g, 0);
        if (r <= 0) return -1;
        g += (size_t)r;
    }
    return 0;
}

static int rd_until_nul(int fd, char *out, size_t cap)
{
    size_t i = 0;
    for (;;) {
        char c;
        if (rd(fd, &c, 1)) return -1;
        if (i + 1 < cap) out[i++] = c;
        if (c == 0) return 0;
    }
}

static void wr(int fd, const void *b, size_t n)
{
    if (write(fd, b, n) < 0) { /* peer gone; test will notice */ }
}

/* Read the marker line the mock writes after a successful handshake. */
static void read_marker(int fd, char *out, size_t cap)
{
    size_t i = 0;
    while (i + 1 < cap) {
        char c;
        if (sc_recv_all(fd, &c, 1, 3000) != 1) break;
        if (c == '\n') break;
        out[i++] = c;
    }
    out[i] = '\0';
}

typedef void (*server_fn)(int fd);

static pid_t spawn_pair(server_fn fn, int *client_fd)
{
    int sv[2];
    pid_t pid;
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    pid = fork();
    if (pid == 0) {
        close(sv[0]);
        fn(sv[1]);
        close(sv[1]);
        _exit(0);
    }
    close(sv[1]);
    *client_fd = sv[0];
    return pid;
}

static void reap(pid_t pid, int fd)
{
    close(fd);
    waitpid(pid, NULL, 0);
}

static sc_proxy_item make_px(int ver, int auth)
{
    sc_proxy_item p;
    memset(&p, 0, sizeof(p));
    strcpy(p.server, "127.0.0.1");
    p.port = 1080; p.version = ver; p.in_use = 1; p.auth = auth;
    if (auth) { strcpy(p.login, "bob"); strcpy(p.password, "s3cret");
                strcpy(p.ident, "bob"); }
    return p;
}

/* -------------------------------------------------------- mock servers */

static int g_s5_auth, g_s5_refuse;

/* SOCKS5 server side up to and including the request: negotiates (and checks
 * user/pass), then parses the request. Does not reply to the request.
 * "host:port" of the request goes to target, the command to *cmd. */
static int s5_handshake(int fd, int *cmd, char *target, size_t cap)
{
    unsigned char b[300], hdr[4];
    char host[260];
    unsigned port;

    if (rd(fd, b, 3)) return -1;                  /* VER NMETHODS METHOD */
    b[0] = 5; b[1] = b[2];                        /* echo chosen method  */
    wr(fd, b, 2);
    if (b[1] == 2) {
        unsigned char ul, pl; char u[256], p[256];
        if (rd(fd, b, 1) || rd(fd, &ul, 1) || rd(fd, u, ul) ||
            rd(fd, &pl, 1) || rd(fd, p, pl)) return -1;
        u[ul] = 0; p[pl] = 0;
        if (strcmp(u, "bob") || strcmp(p, "s3cret")) {
            wr(fd, "\x01\x01", 2); return -1;
        }
        wr(fd, "\x01\x00", 2);
    }
    if (rd(fd, hdr, 4)) return -1;
    *cmd = hdr[1];
    if (hdr[3] == 1) {
        unsigned char ip[4];
        if (rd(fd, ip, 4)) return -1;
        snprintf(host, sizeof(host), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    } else {
        unsigned char l;
        if (rd(fd, &l, 1) || rd(fd, host, l)) return -1;
        host[l] = 0;
    }
    { unsigned char pn[2];
      if (rd(fd, pn, 2)) return -1;
      port = (unsigned)(pn[0] << 8 | pn[1]); }
    snprintf(target, cap, "%s:%u", host, port);
    return 0;
}

/* A complete CONNECT-only SOCKS5 server-side handshake. */
static int s5_serve(int fd, char *target, size_t cap)
{
    int cmd;
    if (s5_handshake(fd, &cmd, target, cap)) return -1;
    if (g_s5_refuse) {
        wr(fd, "\x05\x05\x00\x01\0\0\0\0\0\0", 10);
        return -1;
    }
    wr(fd, "\x05\x00\x00\x01\0\0\0\0\0\0", 10);
    return 0;
}

static void srv_s5(int fd)
{
    char t[300], m[320];
    if (s5_serve(fd, t, sizeof(t)) == 0) {
        snprintf(m, sizeof(m), "T:%s\n", t);
        wr(fd, m, strlen(m));
    }
}

static void srv_s4(int fd)
{
    unsigned char h[8];
    char user[64], host[260] = "", m[400];
    if (rd(fd, h, 8)) return;
    if (rd_until_nul(fd, user, sizeof(user))) return;
    if (h[4] == 0 && h[5] == 0 && h[6] == 0 && h[7] != 0)
        rd_until_nul(fd, host, sizeof(host));
    else
        snprintf(host, sizeof(host), "%u.%u.%u.%u", h[4], h[5], h[6], h[7]);
    wr(fd, "\x00\x5A\0\0\0\0\0\0", 8);
    snprintf(m, sizeof(m), "T:%s|%s:%u\n", user, host, (unsigned)(h[2] << 8 | h[3]));
    wr(fd, m, strlen(m));
}

/* Read an HTTP header block (to CRLFCRLF) byte by byte. */
static int http_read_req(int fd, char *buf, size_t cap)
{
    size_t n = 0;
    while (n + 1 < cap) {
        if (rd(fd, buf + n, 1)) return -1;
        n++; buf[n] = 0;
        if (n >= 4 && !strcmp(buf + n - 4, "\r\n\r\n")) return 0;
    }
    return -1;
}

static int g_http_mode;   /* 0 plain, 1 basic, 2 refuse, 3 ntlm */

static const unsigned char NTLM_CH[8] =
    {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef};
/* NTLMv1 NT response of "password" for NTLM_CH (cross-checked with passlib). */
static const unsigned char NTLM_NT_EXPECT[24] = {
    0xDD,0x54,0x28,0xB0,0x1E,0x86,0xF4,0xDF,0xCA,0xBE,0xAC,0x39,
    0x49,0x46,0xDB,0xD4,0x3E,0xE8,0x8F,0x79,0x4D,0xD6,0x32,0x55 };

static void srv_http(int fd)
{
    char req[4096], line[300], m[400];
    if (http_read_req(fd, req, sizeof(req))) return;
    snprintf(line, sizeof(line), "%.*s", (int)strcspn(req, "\r"), req);

    if (g_http_mode == 2) {
        const char *r = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        wr(fd, r, strlen(r));
        return;
    }
    if (g_http_mode == 1 && !strstr(req, "Proxy-Authorization: Basic Ym9iOnMzY3JldA=="))
        return;

    if (g_http_mode == 3) {
        /* step 1: expect type-1, answer 407 + type-2 (with a body to drain) */
        char *p = strstr(req, "Proxy-Authorization: NTLM ");
        unsigned char t1[256], t2[40], t3[1024];
        char b64[200], resp[800];
        size_t n;
        if (!p) return;
        n = sc_base64_decode(p + 26, t1, sizeof(t1));
        if (n < 8 || memcmp(t1, "NTLMSSP", 8) || t1[8] != 1) return;
        memset(t2, 0, sizeof(t2)); memcpy(t2, "NTLMSSP", 8); t2[8] = 2;
        memcpy(t2 + 24, NTLM_CH, 8);
        sc_base64_encode(t2, sizeof(t2), b64);
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 407 Proxy Authentication Required\r\n"
                 "Proxy-Authenticate: NTLM %s\r\n"
                 "Content-Length: 5\r\n\r\nSORRY", b64);
        wr(fd, resp, strlen(resp));

        /* step 3: type-3 must carry the right NT response */
        if (http_read_req(fd, req, sizeof(req))) return;
        p = strstr(req, "Proxy-Authorization: NTLM ");
        if (!p) return;
        n = sc_base64_decode(p + 26, t3, sizeof(t3));
        if (n < 64 || t3[8] != 3) return;
        { unsigned off = t3[24] | (t3[25] << 8);
          if (off + 24 > n || memcmp(t3 + off, NTLM_NT_EXPECT, 24)) return; }
    }

    /* tunnel data follows the 200 immediately, in the same write */
    snprintf(m, sizeof(m),
             "HTTP/1.1 200 Connection established\r\n\r\nHELLO %.*s",
             (int)strcspn(line + 8, " "), line + 8);
    wr(fd, m, strlen(m));
}

/* ------------------------------------------------------------ test groups */

static void test_base64(void)
{
    static const struct { const char *plain, *b64; } v[] = {
        {"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"} };
    size_t i;
    printf("base64\n");
    for (i = 0; i < sizeof(v) / sizeof(v[0]); ++i) {
        char enc[64]; unsigned char dec[64];
        size_t n = sc_base64_encode((const unsigned char *)v[i].plain,
                                    strlen(v[i].plain), enc);
        CHECK(n == strlen(v[i].b64) && strcmp(enc, v[i].b64) == 0);
        n = sc_base64_decode(v[i].b64, dec, sizeof(dec));
        CHECK(n == strlen(v[i].plain) && memcmp(dec, v[i].plain, n) == 0);
    }
    { unsigned char d[2];
      CHECK(sc_base64_decode("Zm9vYmFy", d, sizeof(d)) == (size_t)-1);   /* overflow */
      CHECK(sc_base64_decode("Zm9*", d, sizeof(d)) == (size_t)-1); }     /* bad char */
}

static void test_direct(void)
{
    sc_direct d;
    printf("direct rules\n");
    sc_direct_init(&d);
    CHECK(sc_direct_add_addr(&d, "10.0.0.0/8") == 0);
    CHECK(sc_direct_add_addr(&d, "192.168.1.0/24") == 0);
    CHECK(sc_direct_add_addr(&d, "172.16.0.0/12") == 0);
    CHECK(sc_direct_add_addr(&d, "8.8.8.8") == 0);
    CHECK(sc_direct_add_addr(&d, "bogus") != 0);

#define A(s) inet_addr(s)
    CHECK(sc_direct_is_addr(&d, A("10.1.2.3")));        /* /8  */
    CHECK(sc_direct_is_addr(&d, A("10.255.255.255")));
    CHECK(!sc_direct_is_addr(&d, A("11.0.0.1")));
    CHECK(sc_direct_is_addr(&d, A("192.168.1.77")));    /* /24 */
    CHECK(!sc_direct_is_addr(&d, A("192.168.2.1")));
    CHECK(sc_direct_is_addr(&d, A("172.31.255.1")));    /* /12 */
    CHECK(!sc_direct_is_addr(&d, A("172.32.0.1")));
    CHECK(sc_direct_is_addr(&d, A("8.8.8.8")));         /* host */
    CHECK(!sc_direct_is_addr(&d, A("8.8.8.9")));
    CHECK(sc_direct_is_addr(&d, A("127.0.0.1")));       /* loopback built in */
    CHECK(sc_direct_is_addr(&d, 0));
    CHECK(!sc_direct_is_addr(&d, A("1.1.1.1")));

    sc_direct_add_port(&d, 445);
    CHECK(sc_direct_is_port(&d, htons(445)));
    CHECK(!sc_direct_is_port(&d, htons(80)));
}

static void test_ntlm(void)
{
    unsigned char t1[64], t3[512];
    size_t n;
    printf("ntlm\n");
    n = sc_ntlm_type1(t1, sizeof(t1));
    CHECK(n == 32 && memcmp(t1, "NTLMSSP", 8) == 0 && t1[8] == 1);
    n = sc_ntlm_type3("DOM", "HOST", "user", "password", NTLM_CH, t3, sizeof(t3));
    CHECK(n > 64 && t3[8] == 3);
    { unsigned off = t3[24] | (t3[25] << 8);
      CHECK(memcmp(t3 + off, NTLM_NT_EXPECT, 24) == 0); }
    CHECK(sc_ntlm_type3("D", "H", "u", "p", NTLM_CH, t3, 16) == 0);  /* too small */
}

static void test_config(void)
{
    sc_config a, b;
    sc_proxy_item p;
    char path[] = "/tmp/sockcap_test_XXXXXX";
    int fd = mkstemp(path);
    printf("config round-trip\n");
    close(fd);

    sc_config_defaults(&a);
    a.log_level = 0x2E; a.timeout_ms = 4321; a.resolve_dns = 1;
    p = make_px(SC_PROXY_HTTP, 1); p.ntlm = 1; strcpy(p.domain, "CORP");
    strcpy(p.server, "proxy.example"); p.port = 3128;
    sc_chain_add(&a.chain, &p);
    p = make_px(SC_PROXY_SOCKS5, 0); p.in_use = 0;
    sc_chain_add(&a.chain, &p);
    sc_direct_add_addr(&a.direct, "10.0.0.0/8");
    sc_direct_add_addr(&a.direct, "192.168.5.5");
    sc_direct_add_addr(&a.direct, "172.16.0.0/12");
    sc_direct_add_port(&a.direct, 445);

    CHECK(sc_config_save(&a, path) == 0);
    CHECK(sc_config_load(&b, path) == 0);
    CHECK(b.log_level == 0x2E && b.timeout_ms == 4321 && b.resolve_dns == 1);
    CHECK(b.chain.count == 2);
    CHECK(!strcmp(b.chain.items[0].server, "proxy.example") &&
          b.chain.items[0].port == 3128 && b.chain.items[0].ntlm == 1 &&
          !strcmp(b.chain.items[0].domain, "CORP") &&
          !strcmp(b.chain.items[0].password, "s3cret"));
    CHECK(b.chain.items[1].in_use == 0);
    CHECK(b.direct.addr_count == 3 && b.direct.port_count == 1);
    CHECK(sc_direct_is_addr(&b.direct, inet_addr("10.9.9.9")));
    CHECK(!sc_direct_is_addr(&b.direct, inet_addr("11.9.9.9")));
    CHECK(sc_direct_is_addr(&b.direct, inet_addr("192.168.5.5")));
    CHECK(!sc_direct_is_addr(&b.direct, inet_addr("192.168.5.6")));
    CHECK(sc_direct_is_addr(&b.direct, inet_addr("172.20.1.1")));
    unlink(path);
}

static void test_socks5(void)
{
    int fd; pid_t pid; char m[300];
    sc_proxy_item p;
    printf("socks5\n");

    g_s5_auth = 0; g_s5_refuse = 0; p = make_px(SC_PROXY_SOCKS5, 0);
    pid = spawn_pair(srv_s5, &fd);
    CHECK(sc_socks5_connect(fd, &p, "1.2.3.4", 80, 3000) == 0);
    read_marker(fd, m, sizeof(m)); CHECK(!strcmp(m, "T:1.2.3.4:80"));
    reap(pid, fd);

    pid = spawn_pair(srv_s5, &fd);
    CHECK(sc_socks5_connect(fd, &p, "example.com", 443, 3000) == 0);
    read_marker(fd, m, sizeof(m)); CHECK(!strcmp(m, "T:example.com:443"));
    reap(pid, fd);

    p = make_px(SC_PROXY_SOCKS5, 1);                 /* user/pass auth */
    pid = spawn_pair(srv_s5, &fd);
    CHECK(sc_socks5_connect(fd, &p, "example.com", 22, 3000) == 0);
    read_marker(fd, m, sizeof(m)); CHECK(!strcmp(m, "T:example.com:22"));
    reap(pid, fd);

    strcpy(p.password, "wrong");                     /* bad credentials */
    pid = spawn_pair(srv_s5, &fd);
    CHECK(sc_socks5_connect(fd, &p, "example.com", 22, 3000) == -1);
    reap(pid, fd);

    g_s5_refuse = 1; p = make_px(SC_PROXY_SOCKS5, 0);   /* server refuses */
    pid = spawn_pair(srv_s5, &fd);
    CHECK(sc_socks5_connect(fd, &p, "example.com", 80, 3000) == -1);
    reap(pid, fd);
    g_s5_refuse = 0;
}

static void test_socks4(void)
{
    int fd; pid_t pid; char m[300];
    sc_proxy_item p = make_px(SC_PROXY_SOCKS4, 1);
    printf("socks4/4a\n");

    pid = spawn_pair(srv_s4, &fd);
    CHECK(sc_socks4_connect(fd, &p, "9.8.7.6", 8080, 3000) == 0);
    read_marker(fd, m, sizeof(m)); CHECK(!strcmp(m, "T:bob|9.8.7.6:8080"));
    reap(pid, fd);

    pid = spawn_pair(srv_s4, &fd);                   /* 4a: hostname */
    CHECK(sc_socks4_connect(fd, &p, "example.org", 25, 3000) == 0);
    read_marker(fd, m, sizeof(m)); CHECK(!strcmp(m, "T:bob|example.org:25"));
    reap(pid, fd);
}

static void test_http(void)
{
    int fd; pid_t pid; char m[300];
    sc_proxy_item p;
    printf("http connect\n");

    g_http_mode = 0; p = make_px(SC_PROXY_HTTP, 0);
    pid = spawn_pair(srv_http, &fd);
    CHECK(sc_http_connect(fd, &p, "example.com", 443, 3000) == 0);
    /* bytes the server sent right after the 200 must still be readable */
    memset(m, 0, sizeof(m));
    CHECK(sc_recv_all(fd, m, 5, 3000) == 5 && !memcmp(m, "HELLO", 5));
    reap(pid, fd);

    g_http_mode = 1; p = make_px(SC_PROXY_HTTP, 1);  /* Basic auth */
    pid = spawn_pair(srv_http, &fd);
    CHECK(sc_http_connect(fd, &p, "example.com", 443, 3000) == 0);
    reap(pid, fd);

    g_http_mode = 2; p = make_px(SC_PROXY_HTTP, 0);  /* 403 */
    pid = spawn_pair(srv_http, &fd);
    CHECK(sc_http_connect(fd, &p, "example.com", 443, 3000) == -1);
    reap(pid, fd);

    g_http_mode = 3; p = make_px(SC_PROXY_HTTP, 1); p.ntlm = 1;   /* NTLM */
    strcpy(p.password, "password"); strcpy(p.domain, "DOM");
    pid = spawn_pair(srv_http, &fd);
    CHECK(sc_http_connect(fd, &p, "example.com", 443, 3000) == 0);
    memset(m, 0, sizeof(m));
    CHECK(sc_recv_all(fd, m, 5, 3000) == 5 && !memcmp(m, "HELLO", 5));
    reap(pid, fd);
    g_http_mode = 0;
}

/* Two-hop chain over a real loopback TCP connection. */
static void test_chain(void)
{
    int ls, port, fd; pid_t pid;
    struct sockaddr_in sa; socklen_t sl = sizeof(sa);
    sc_chain ch; sc_proxy_item p; char m[400];
    printf("chain (2 hops over tcp)\n");

    ls = socket(AF_INET, SOCK_STREAM, 0);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(ls, (struct sockaddr *)&sa, sizeof(sa));
    listen(ls, 1);
    getsockname(ls, (struct sockaddr *)&sa, &sl);
    port = ntohs(sa.sin_port);

    g_s5_auth = 0; g_s5_refuse = 0;
    pid = fork();
    if (pid == 0) {
        char t1[300], t2[300], out[700];
        int c = accept(ls, NULL, NULL);
        if (s5_serve(c, t1, sizeof(t1)) == 0 && s5_serve(c, t2, sizeof(t2)) == 0) {
            snprintf(out, sizeof(out), "T:%s;%s\n", t1, t2);
            wr(c, out, strlen(out));
        }
        close(c); _exit(0);
    }

    sc_chain_init(&ch);
    p = make_px(SC_PROXY_SOCKS5, 0); p.port = port;               /* hop 1 */
    sc_chain_add(&ch, &p);
    p = make_px(SC_PROXY_SOCKS5, 0);                              /* hop 2 */
    strcpy(p.server, "10.9.9.9"); p.port = 1081;
    sc_chain_add(&ch, &p);

    fd = sc_chain_connect(&ch, "example.org", 80, 3000);
    CHECK(fd != SC_INVALID_SOCKET);
    if (fd != SC_INVALID_SOCKET) {
        read_marker(fd, m, sizeof(m));
        CHECK(!strcmp(m, "T:10.9.9.9:1081;example.org:80"));
        close(fd);
    }
    waitpid(pid, NULL, 0);
    close(ls);

    sc_chain_init(&ch);                                  /* empty chain */
    CHECK(sc_chain_connect(&ch, "example.org", 80, 500) == SC_INVALID_SOCKET);
}


/* ------------------------------------------------- UDP / BIND mock servers */

static int listen_ephemeral(int *port)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa; socklen_t sl = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(ls, (struct sockaddr *)&sa, sizeof(sa));
    listen(ls, 1);
    getsockname(ls, (struct sockaddr *)&sa, &sl);
    *port = ntohs(sa.sin_port);
    return ls;
}

static int g_udp_zero_bnd, g_udp_two_hop;

/* A real UDP relay: accepts the control connection, answers UDP ASSOCIATE,
 * then echoes datagrams back ("ECHO:" + payload) with the destination address
 * as the source — after first sending two packets a correct client must drop:
 * one from a foreign address (127.0.0.2) and one with FRAG != 0. */
static void udp_child(int ls)
{
    char t[300], m[320];
    int cmd, c, us, ev;
    unsigned char pkt[2048], out[2200], rep[10];
    struct sockaddr_in a, cli;
    socklen_t l;

    alarm(15);
    c = accept(ls, NULL, NULL);
    if (g_udp_two_hop &&
        (s5_serve(c, t, sizeof(t)) || strcmp(t, "10.9.9.9:1081"))) _exit(1);
    if (s5_handshake(c, &cmd, t, sizeof(t)) || cmd != 3) _exit(1);

    us = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(us, (struct sockaddr *)&a, sizeof(a));
    l = sizeof(a); getsockname(us, (struct sockaddr *)&a, &l);

    ev = socket(AF_INET, SOCK_DGRAM, 0);          /* foreign-source socket */
    { struct sockaddr_in e = a; e.sin_addr.s_addr = inet_addr("127.0.0.2");
      e.sin_port = 0; bind(ev, (struct sockaddr *)&e, sizeof(e)); }

    rep[0] = 5; rep[1] = 0; rep[2] = 0; rep[3] = 1;
    { uint32_t ip = g_udp_zero_bnd ? 0 : htonl(INADDR_LOOPBACK);
      memcpy(rep + 4, &ip, 4); }
    memcpy(rep + 8, &a.sin_port, 2);
    wr(c, rep, 10);
    snprintf(m, sizeof(m), "A:%s\n", t);          /* what the client advertised */
    wr(c, m, strlen(m));

    for (;;) {
        fd_set rf; struct timeval tv = {10, 0};
        sc_endpoint dst; size_t off; int n; char pay[1500];
        FD_ZERO(&rf); FD_SET(c, &rf); FD_SET(us, &rf);
        if (select((c > us ? c : us) + 1, &rf, NULL, NULL, &tv) <= 0) break;
        if (FD_ISSET(c, &rf)) {
            char x;
            if (recv(c, &x, 1, 0) <= 0) break;    /* client closed control */
        }
        if (!FD_ISSET(us, &rf)) continue;
        l = sizeof(cli);
        n = (int)recvfrom(us, pkt, sizeof(pkt), 0, (struct sockaddr *)&cli, &l);
        if (n <= 0 || sc_udp_unpack(pkt, (size_t)n, &dst, &off) != 0) continue;

        { size_t k = sc_udp_pack(dst.host, dst.port, "EVIL", 4, out, sizeof(out));
          sendto(ev, out, k, 0, (struct sockaddr *)&cli, l); }      /* foreign */
        { size_t k = sc_udp_pack(dst.host, dst.port, "FRAG", 4, out, sizeof(out));
          out[2] = 1;
          sendto(us, out, k, 0, (struct sockaddr *)&cli, l); }      /* fragment */
        { int pl = snprintf(pay, sizeof(pay), "ECHO:%.*s", (int)(n - off), pkt + off);
          size_t k = sc_udp_pack(dst.host, dst.port, pay, (size_t)pl, out, sizeof(out));
          sendto(us, out, k, 0, (struct sockaddr *)&cli, l); }      /* real one */
    }
    _exit(0);
}

static int g_bind_refuse1, g_bind_refuse2;

/* SOCKS5 BIND: reply 1 (listening at 0.0.0.0:4321), then, a moment later,
 * reply 2 (peer 10.1.2.3:5555), a marker with the requested peer, and data. */
static void bind_child(int ls)
{
    char t[300], m[320];
    int cmd, c;

    alarm(15);
    c = accept(ls, NULL, NULL);
    if (s5_handshake(c, &cmd, t, sizeof(t)) || cmd != 2) _exit(1);
    if (g_bind_refuse1) { wr(c, "\x05\x02\x00\x01\0\0\0\0\0\0", 10); _exit(0); }
    wr(c, "\x05\x00\x00\x01\0\0\0\0\x10\xE1", 10);                  /* port 4321 */
    usleep(150 * 1000);
    if (g_bind_refuse2) { wr(c, "\x05\x05\x00\x01\0\0\0\0\0\0", 10); _exit(0); }
    wr(c, "\x05\x00\x00\x01\x0A\x01\x02\x03\x15\xB3", 10);          /* 10.1.2.3:5555 */
    snprintf(m, sizeof(m), "T:%s\nDATA", t);
    wr(c, m, strlen(m));
    usleep(200 * 1000);
    _exit(0);
}

static pid_t spawn_listener(void (*child)(int), int *port)
{
    int ls = listen_ephemeral(port);
    pid_t pid = fork();
    if (pid == 0) { child(ls); _exit(0); }
    close(ls);
    return pid;
}

static sc_chain one_hop(int port)
{
    sc_chain ch; sc_proxy_item p = make_px(SC_PROXY_SOCKS5, 0);
    sc_chain_init(&ch); p.port = port; sc_chain_add(&ch, &p);
    return ch;
}

/* --------------------------------------------------------- UDP / BIND tests */


/* ------------------------------------------------------------- profiles */

static sc_profile mkprof(const char *name, const char *path, const char *args, const char *dir)
{
    sc_profile p;
    memset(&p, 0, sizeof(p));
    snprintf(p.name, sizeof(p.name), "%s", name);
    snprintf(p.path, sizeof(p.path), "%s", path);
    snprintf(p.args, sizeof(p.args), "%s", args);
    snprintf(p.workdir, sizeof(p.workdir), "%s", dir);
    return p;
}

static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    fputs(text, f);
    fclose(f);
}

static void test_profiles(void)
{
    sc_profiles ps, q;
    sc_profile p;
    char path[] = "/tmp/sockcap_prof_XXXXXX";
    char buf[300], big[700];
    int fd, i;
    printf("profiles\n");

    sc_profiles_init(&ps);
    CHECK(ps.count == 0 && ps.view == SC_VIEW_LARGE);

    /* add / validation / duplicates */
    p = mkprof("  CCHAT  ", "  C:\\CChat\\cchat.exe ", " --x ", "");
    CHECK(sc_profiles_add(&ps, &p) == 0);
    CHECK(!strcmp(ps.items[0].name, "CCHAT") && !strcmp(ps.items[0].path, "C:\\CChat\\cchat.exe")
          && !strcmp(ps.items[0].args, "--x"));                       /* fields are trimmed */
    p = mkprof("cchat", "C:\\other.exe", "", "");
    CHECK(sc_profiles_add(&ps, &p) == -2 && ps.count == 1);           /* same name, other case */
    p = mkprof("", "C:\\a.exe", "", "");            CHECK(sc_profiles_add(&ps, &p) == -1);
    p = mkprof("   ", "C:\\a.exe", "", "");         CHECK(sc_profiles_add(&ps, &p) == -1);
    p = mkprof("A", "", "", "");                    CHECK(sc_profiles_add(&ps, &p) == -1);
    p = mkprof("A\nB", "C:\\a.exe", "", "");        CHECK(sc_profiles_add(&ps, &p) == -1);   /* forged line */
    p = mkprof("A", "C:\\a.exe", "x\r\npath = evil.exe", ""); CHECK(sc_profiles_add(&ps, &p) == -1);
    p = mkprof("MSIMN", "C:\\Program Files\\Outlook Express\\msimn.exe", "/mailurl:x", "C:\\Work");
    CHECK(sc_profiles_add(&ps, &p) == 1 && ps.count == 2);
    CHECK(sc_profiles_find(&ps, "msimn") == 1 && sc_profiles_find(&ps, "nope") == -1);

    /* update */
    p = mkprof("CCHAT", "C:\\new.exe", "", "");
    CHECK(sc_profiles_update(&ps, 0, &p) == 0 && !strcmp(ps.items[0].path, "C:\\new.exe"));
    p = mkprof("cchat", "C:\\new.exe", "", "");                      /* only the case changes: allowed */
    CHECK(sc_profiles_update(&ps, 0, &p) == 0 && !strcmp(ps.items[0].name, "cchat"));
    p = mkprof("msimn", "C:\\x.exe", "", "");
    CHECK(sc_profiles_update(&ps, 0, &p) == -2);                     /* name of another item */
    CHECK(sc_profiles_update(&ps, 5, &p) == -1 && sc_profiles_update(&ps, -1, &p) == -1);

    /* remove */
    p = mkprof("third", "C:\\t.exe", "", "");
    sc_profiles_add(&ps, &p);
    CHECK(sc_profiles_remove(&ps, 0) == 0 && ps.count == 2
          && !strcmp(ps.items[0].name, "MSIMN") && !strcmp(ps.items[1].name, "third"));
    CHECK(sc_profiles_remove(&ps, 9) == -1 && sc_profiles_remove(&ps, -1) == -1 && ps.count == 2);

    /* default name / command line */
    sc_profile_default_name("C:\\Program Files\\CChat\\cchat.exe", buf, sizeof(buf)); CHECK(!strcmp(buf, "cchat"));
    sc_profile_default_name("/usr/bin/foo.bar.exe", buf, sizeof(buf));               CHECK(!strcmp(buf, "foo.bar"));
    sc_profile_default_name("noext", buf, sizeof(buf));                              CHECK(!strcmp(buf, "noext"));
    sc_profile_default_name(".hidden", buf, sizeof(buf));                            CHECK(!strcmp(buf, ".hidden"));
    sc_profile_default_name("C:\\dir\\", buf, sizeof(buf));                          CHECK(buf[0] == '\0');
    sc_profile_default_name("C:\\dir\\longname.exe", buf, 5);                        CHECK(!strcmp(buf, "long"));
    p = mkprof("x", "C:\\a b\\x.exe", "-v --k=1", "");
    CHECK(sc_profile_cmdline(&p, buf, sizeof(buf)) > 0 && !strcmp(buf, "\"C:\\a b\\x.exe\" -v --k=1"));
    p = mkprof("x", "C:\\x.exe", "", "");
    CHECK(sc_profile_cmdline(&p, buf, sizeof(buf)) > 0 && !strcmp(buf, "\"C:\\x.exe\""));
    CHECK(sc_profile_cmdline(&p, buf, 5) == 0);                      /* does not fit */

    /* save / load round trip with awkward values */
    sc_profiles_init(&ps);
    ps.view = SC_VIEW_DETAILS;
    p = mkprof("My App", "C:\\Program Files (x86)\\A;B #1\\app.exe", "--opt=\"a b\" -x=1 ; # tail", "D:\\data dir");
    sc_profiles_add(&ps, &p);
    p = mkprof("Plain", "/opt/plain", "", "");
    sc_profiles_add(&ps, &p);
    fd = mkstemp(path); close(fd);
    CHECK(sc_profiles_save(&ps, path) == 0);
    CHECK(sc_profiles_load(&q, path) == 0 && q.count == 2 && q.view == SC_VIEW_DETAILS);
    CHECK(!strcmp(q.items[0].name, ps.items[0].name) && !strcmp(q.items[0].path, ps.items[0].path)
          && !strcmp(q.items[0].args, ps.items[0].args) && !strcmp(q.items[0].workdir, ps.items[0].workdir));
    CHECK(!strcmp(q.items[1].path, "/opt/plain") && q.items[1].args[0] == '\0' && q.items[1].workdir[0] == '\0');
    { char tmpf[300]; snprintf(tmpf, sizeof(tmpf), "%s.tmp", path); CHECK(access(tmpf, F_OK) != 0); }  /* temp file gone */

    for (i = 0; i < 4; ++i) {                                         /* every view survives a round trip */
        ps.view = i; sc_profiles_save(&ps, path); sc_profiles_load(&q, path);
        CHECK(q.view == i);
    }

    /* load: missing / hostile / sloppy files */
    CHECK(sc_profiles_load(&q, "/nonexistent/dir/profiles.conf") == -1 && q.count == 0 && q.view == SC_VIEW_LARGE);
    memset(big, 'a', 600); big[600] = '\0';
    snprintf(buf, sizeof(buf), "x");
    {
        char text[2000];
        snprintf(text, sizeof(text),
            "; comment\n# comment\nstray = line outside\n"
            "[unknown]\nname = ignored\n"
            "[gui]\nVIEW = Small\nfuture = 1\n"
            "[profile]\n  NAME = Good \n PATH=C:\\good.exe\nArgs =  -a  \nunknown = x\n"
            "[profile]\nname = NoPath\n"
            "[profile]\nname = good\npath = C:\\dupe.exe\n"
            "[profile]\nname = Huge\npath = %s\n"
            "[profile]\nname = Last\npath = C:\\last.exe", big);
        write_file(path, text);
    }
    CHECK(sc_profiles_load(&q, path) == 0 && q.view == SC_VIEW_SMALL);
    CHECK(q.count == 2 && !strcmp(q.items[0].name, "Good") && !strcmp(q.items[0].path, "C:\\good.exe")
          && !strcmp(q.items[0].args, "-a") && !strcmp(q.items[1].name, "Last"));   /* no-path, dupe, oversized skipped */

    /* capacity and unwritable target */
    sc_profiles_init(&ps);
    for (i = 0; i < SC_MAX_PROFILES; ++i) {
        snprintf(buf, sizeof(buf), "p%d", i);
        p = mkprof(buf, "C:\\x.exe", "", "");
        if (sc_profiles_add(&ps, &p) != i) break;
    }
    CHECK(i == SC_MAX_PROFILES && ps.count == SC_MAX_PROFILES);
    p = mkprof("one-too-many", "C:\\x.exe", "", "");
    CHECK(sc_profiles_add(&ps, &p) == -1);
    CHECK(sc_profiles_save(&ps, "/nonexistent_dir/p.conf") == -1);
    CHECK(sc_profiles_save(&ps, path) == 0 && sc_profiles_load(&q, path) == 0 && q.count == SC_MAX_PROFILES);
    unlink(path);
}

static void test_udp_framing(void)
{
    unsigned char pk[600]; char big[300];
    sc_endpoint ep; size_t off, n;
    printf("udp framing\n");

    n = sc_udp_pack("1.2.3.4", 53, "abc", 3, pk, sizeof(pk));
    CHECK(n == 10 + 3 && pk[3] == 1 && pk[2] == 0);
    CHECK(sc_udp_unpack(pk, n, &ep, &off) == 0 && !strcmp(ep.host, "1.2.3.4")
          && ep.port == 53 && off == 10 && !memcmp(pk + off, "abc", 3));

    n = sc_udp_pack("example.com", 443, "xy", 2, pk, sizeof(pk));
    CHECK(n == 5 + 11 + 2 + 2 && pk[3] == 3);
    CHECK(sc_udp_unpack(pk, n, &ep, &off) == 0 && !strcmp(ep.host, "example.com")
          && ep.port == 443 && !memcmp(pk + off, "xy", 2));

    CHECK(sc_udp_pack("1.2.3.4", 1, "abc", 3, pk, 8) == 0);          /* cap too small */
    memset(big, 'a', 256); big[256] = 0;
    CHECK(sc_udp_pack(big, 1, "", 0, pk, sizeof(pk)) == 0);          /* name > 255 */
    CHECK(sc_udp_pack("", 1, "", 0, pk, sizeof(pk)) == 0);           /* empty host */

    n = sc_udp_pack("1.2.3.4", 53, "abc", 3, pk, sizeof(pk));
    pk[2] = 1;
    CHECK(sc_udp_unpack(pk, n, &ep, &off) == -2);                    /* fragment */
    pk[2] = 0;
    CHECK(sc_udp_unpack(pk, 5, &ep, &off) == -1);                    /* truncated */
    CHECK(sc_udp_unpack(pk, 3, &ep, &off) == -1);
    pk[3] = 9;
    CHECK(sc_udp_unpack(pk, n, &ep, &off) == -1);                    /* bad ATYP */
    { unsigned char v6[40] = {0,0,0,4}; v6[19] = 1; v6[20] = 0; v6[21] = 80;
      CHECK(sc_udp_unpack(v6, 22, &ep, &off) == 0 && !strcmp(ep.host, "::1")
            && ep.port == 80 && off == 22); }
}

static void test_udp_session(void)
{
    int port; pid_t pid; sc_chain ch; sc_udp u; char m[100], buf[100];
    sc_endpoint from; struct sockaddr_in la; socklen_t sl = sizeof(la);
    printf("udp associate session\n");

    g_udp_zero_bnd = 0; g_udp_two_hop = 0;
    pid = spawn_listener(udp_child, &port);
    ch = one_hop(port);
    CHECK(sc_udp_open(&ch, 0, &u, 3000) == 0);
    read_marker(u.ctrl, m, sizeof(m));
    getsockname(u.udp, (struct sockaddr *)&la, &sl);
    { char want[64];
      snprintf(want, sizeof(want), "A:127.0.0.1:%u", ntohs(la.sin_port));
      CHECK(!strcmp(m, want)); }                  /* advertised our real addr */

    CHECK(sc_udp_alive(&u));
    CHECK(sc_udp_sendto(&u, "8.8.8.8", 53, "hello", 5) == 5);
    memset(buf, 0, sizeof(buf));
    CHECK(sc_udp_recvfrom(&u, &from, buf, sizeof(buf), 3000) == 10
          && !memcmp(buf, "ECHO:hello", 10)    /* EVIL and FRAG were dropped */
          && !strcmp(from.host, "8.8.8.8") && from.port == 53);

    CHECK(sc_udp_sendto(&u, "example.com", 123, "ntp", 3) == 3);   /* domain dest */
    memset(buf, 0, sizeof(buf));
    CHECK(sc_udp_recvfrom(&u, &from, buf, sizeof(buf), 3000) == 8
          && !memcmp(buf, "ECHO:ntp", 8)
          && !strcmp(from.host, "example.com") && from.port == 123);

    CHECK(sc_udp_recvfrom(&u, &from, buf, sizeof(buf), 200) == 0);  /* timeout */

    CHECK(sc_udp_sendto(&u, "8.8.8.8", 53, "truncate-me", 11) == 11);
    CHECK(sc_udp_recvfrom(&u, &from, buf, 4, 3000) == 4              /* cap respected */
          && !memcmp(buf, "ECHO", 4));
    sc_udp_close(&u);
    waitpid(pid, NULL, 0);

    /* "UDP hack": advertise 0.0.0.0:0; relay answers 0.0.0.0 -> use server addr */
    g_udp_zero_bnd = 1;
    pid = spawn_listener(udp_child, &port);
    ch = one_hop(port);
    CHECK(sc_udp_open(&ch, 1, &u, 3000) == 0);
    read_marker(u.ctrl, m, sizeof(m));
    CHECK(!strcmp(m, "A:0.0.0.0:0"));
    CHECK(sc_udp_sendto(&u, "1.1.1.1", 9, "x", 1) == 1);
    CHECK(sc_udp_recvfrom(&u, &from, buf, sizeof(buf), 3000) == 6);
    sc_udp_close(&u);
    waitpid(pid, NULL, 0);
    g_udp_zero_bnd = 0;

    /* control connection reaches the SOCKS5 relay through an earlier hop */
    g_udp_two_hop = 1;
    pid = spawn_listener(udp_child, &port);
    { sc_proxy_item p;
      sc_chain_init(&ch);
      p = make_px(SC_PROXY_SOCKS5, 0); p.port = port; sc_chain_add(&ch, &p);
      p = make_px(SC_PROXY_SOCKS5, 0); strcpy(p.server, "10.9.9.9"); p.port = 1081;
      sc_chain_add(&ch, &p); }
    CHECK(sc_udp_open(&ch, 0, &u, 3000) == 0);
    CHECK(sc_udp_sendto(&u, "8.8.4.4", 53, "hop", 3) == 3);
    CHECK(sc_udp_recvfrom(&u, &from, buf, sizeof(buf), 3000) == 8);
    sc_udp_close(&u);
    waitpid(pid, NULL, 0);
    g_udp_two_hop = 0;

    /* association dies with the control connection */
    pid = spawn_listener(udp_child, &port);
    ch = one_hop(port);
    CHECK(sc_udp_open(&ch, 0, &u, 3000) == 0);
    kill(pid, SIGKILL); waitpid(pid, NULL, 0);
    usleep(100 * 1000);
    CHECK(!sc_udp_alive(&u));
    CHECK(sc_udp_sendto(&u, "8.8.8.8", 53, "x", 1) == -1);
    sc_udp_close(&u);

    /* last hop must be SOCKS5 */
    { sc_proxy_item p = make_px(SC_PROXY_HTTP, 0);
      sc_chain_init(&ch); p.port = 1; sc_chain_add(&ch, &p);
      CHECK(sc_udp_open(&ch, 0, &u, 500) == -1); }
}

static void test_bind(void)
{
    int port; pid_t pid; sc_chain ch; sc_bind b; sc_endpoint peer; char m[100];
    char buf[8] = {0};
    printf("socks5 bind\n");

    g_bind_refuse1 = g_bind_refuse2 = 0;
    pid = spawn_listener(bind_child, &port);
    ch = one_hop(port);
    CHECK(sc_bind_open(&ch, "9.9.9.9", 2222, &b, 3000) == 0);
    CHECK(!strcmp(b.listen_ep.host, "127.0.0.1") && b.listen_ep.port == 4321);
    CHECK(!b.accepted && sc_bind_accept(&b, &peer, 3000) == 0 && b.accepted);
    CHECK(!strcmp(peer.host, "10.1.2.3") && peer.port == 5555);
    read_marker(b.ctrl, m, sizeof(m));
    CHECK(!strcmp(m, "T:9.9.9.9:2222"));             /* server saw our peer */
    CHECK(sc_recv_all(b.ctrl, buf, 4, 3000) == 4 && !memcmp(buf, "DATA", 4));
    CHECK(sc_bind_accept(&b, &peer, 100) == -1);     /* only once */
    sc_bind_close(&b);
    waitpid(pid, NULL, 0);

    g_bind_refuse1 = 1;                              /* proxy refuses to listen */
    pid = spawn_listener(bind_child, &port);
    ch = one_hop(port);
    CHECK(sc_bind_open(&ch, "9.9.9.9", 2222, &b, 3000) == -1);
    waitpid(pid, NULL, 0);
    g_bind_refuse1 = 0;

    g_bind_refuse2 = 1;                              /* incoming conn fails */
    pid = spawn_listener(bind_child, &port);
    ch = one_hop(port);
    CHECK(sc_bind_open(&ch, "9.9.9.9", 2222, &b, 3000) == 0);
    CHECK(sc_bind_accept(&b, &peer, 3000) == -1);
    sc_bind_close(&b);
    waitpid(pid, NULL, 0);
    g_bind_refuse2 = 0;

    { sc_proxy_item p = make_px(SC_PROXY_SOCKS4, 0);  /* last hop not SOCKS5 */
      sc_chain_init(&ch); p.port = 1; sc_chain_add(&ch, &p);
      CHECK(sc_bind_open(&ch, "9.9.9.9", 2222, &b, 500) == -1); }
}

int main(void)
{
    sc_log_open(NULL, SC_LOG_NONE);
    sc_net_init();

    test_base64();
    test_direct();
    test_ntlm();
    test_config();
    test_profiles();
    test_socks5();
    test_socks4();
    test_http();
    test_chain();
    test_udp_framing();
    test_udp_session();
    test_bind();

    printf("\n%d checks, %d failed\n", g_runs, g_fails);
    return g_fails ? 1 : 0;
}
