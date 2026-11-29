/*
 * sc_forward.c — local TCP forwarder through the proxy chain.
 *
 * Listens on a local port and tunnels every accepted connection to a fixed
 * destination via the configured proxy chain (or directly if the destination
 * matches a [direct] rule). This exercises the whole proxy32 core port and is
 * easy to test, e.g.:
 *
 *     sc_forward 8080 example.com 80 sockcap.conf
 *     curl -H 'Host: example.com' http://127.0.0.1:8080/
 *
 * Connections are handled one at a time (a demo driver, not the full
 * multi-threaded engine).
 */
#if !defined(_WIN32)
#  define _POSIX_C_SOURCE 200112L   /* select, fd_set */
#endif
#include "sc_config.h"
#include "sc_net.h"
#include "sc_log.h"

#if !defined(_WIN32)
#  include <sys/select.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

static volatile int g_stop = 0;

static void on_sigint(int sig) { (void)sig; g_stop = 1; }

/* Relay bytes between two connected sockets until either side closes. */
static void relay(sc_socket_t a, sc_socket_t b)
{
    char buf[16384];
    for (;;) {
        fd_set rfd;
        struct timeval tv;
        int mx, rc, n;

        FD_ZERO(&rfd);
        FD_SET(a, &rfd);
        FD_SET(b, &rfd);
        mx = (int)((a > b ? a : b) + 1);
        tv.tv_sec = 1; tv.tv_usec = 0;

        rc = select(mx, &rfd, NULL, NULL, &tv);
        if (g_stop) break;
        if (rc < 0) break;
        if (rc == 0) continue;

        if (FD_ISSET(a, &rfd)) {
            n = recv(a, buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (sc_send_all(b, buf, (size_t)n, 10000) != 0) break;
        }
        if (FD_ISSET(b, &rfd)) {
            n = recv(b, buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (sc_send_all(a, buf, (size_t)n, 10000) != 0) break;
        }
    }
}

static sc_socket_t make_listener(uint16_t port)
{
    sc_socket_t ls;
    struct sockaddr_in sa;
    int yes = 1;

    ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls == SC_INVALID_SOCKET)
        return SC_INVALID_SOCKET;

    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (char *)&yes, sizeof(yes));

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);

    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 16) != 0) {
        sc_net_close(ls);
        return SC_INVALID_SOCKET;
    }
    return ls;
}

int main(int argc, char **argv)
{
    sc_config cfg;
    sc_socket_t ls;
    uint16_t listen_port, dest_port;
    const char *dest_host;
    const char *conf_path;

    if (argc < 4) {
        fprintf(stderr,
            "SockCap forwarder (proxy32 core, C port)\n"
            "usage: %s <listen_port> <dest_host> <dest_port> [config.conf]\n",
            argv[0]);
        return 2;
    }

    listen_port = (uint16_t)atoi(argv[1]);
    dest_host   = argv[2];
    dest_port   = (uint16_t)atoi(argv[3]);
    conf_path   = (argc >= 5) ? argv[4] : "sockcap.conf";

    sc_config_defaults(&cfg);
    if (sc_config_load(&cfg, conf_path) != 0)
        fprintf(stderr, "warning: using defaults (no config '%s')\n", conf_path);

    sc_log_open(cfg.log_file, cfg.log_level);

    if (sc_net_init() != 0) {
        fprintf(stderr, "network init failed\n");
        return 1;
    }

    signal(SIGINT, on_sigint);

    ls = make_listener(listen_port);
    if (ls == SC_INVALID_SOCKET) {
        fprintf(stderr, "cannot listen on 127.0.0.1:%u\n", listen_port);
        sc_net_cleanup();
        return 1;
    }

    fprintf(stderr, "listening on 127.0.0.1:%u -> %s:%u via %d proxy hop(s)\n",
            listen_port, dest_host, dest_port, cfg.chain.count);

    while (!g_stop) {
        sc_socket_t client, upstream;
        uint32_t dip;
        int direct = 0;

        client = accept(ls, NULL, NULL);
        if (client == SC_INVALID_SOCKET) {
            if (g_stop) break;
            continue;
        }

        /* Decide direct vs proxied (mirrors direct_addr checks). */
        if (sc_resolve_ipv4(dest_host, &dip) == 0)
            direct = sc_direct_is_addr(&cfg.direct, dip);
        if (sc_direct_is_port(&cfg.direct, htons(dest_port)))
            direct = 1;

        if (direct) {
            sc_log(SC_LOG_CONN, "direct connection to %s:%u", dest_host, dest_port);
            upstream = sc_tcp_connect(dip, dest_port, cfg.timeout_ms);
        } else {
            upstream = sc_chain_connect(&cfg.chain, dest_host, dest_port, cfg.timeout_ms);
        }

        if (upstream == SC_INVALID_SOCKET) {
            sc_log(SC_LOG_WARN, "upstream connect failed");
            sc_net_close(client);
            continue;
        }

        relay(client, upstream);
        sc_net_close(upstream);
        sc_net_close(client);
    }

    fprintf(stderr, "\nshutting down\n");
    sc_net_close(ls);
    sc_net_cleanup();
    sc_log_close();
    return 0;
}
