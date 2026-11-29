/*
 * win_smoke.c — runtime smoke test for the Windows interception layer.
 *
 * Built with MinGW and run (under Wine or on real Windows) by tests/win_smoke.py,
 * which provides a mock SOCKS5 server, an HTTP server and a UDP echo server on
 * loopback. This program loads inject.dll into itself and then uses plain
 * WinSock calls; the hooks must route them through the mock proxy:
 *
 *   win_smoke.exe <inject.dll> <http_port> <udp_echo_port>
 *   win_smoke.exe --child <http_port>          (spawned by the parent)
 *
 * The harness checks, from the proxy's side, what it saw (domain vs IP, UDP
 * relay traffic, and that direct destinations never reached it).
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int g_fail;
#define CHECK(cond, what) do { \
    if (cond) printf("  ok   %s\n", what); \
    else { printf("  FAIL %s\n", what); g_fail++; } } while (0)

/* GET / over a connected TCP socket; true if the reply looks like HTTP 200. */
static int http_get(SOCKET s)
{
    const char *req = "GET / HTTP/1.0\r\nHost: t\r\n\r\n";
    char buf[256];
    int n;
    if (send(s, req, (int)strlen(req), 0) <= 0)
        return 0;
    n = recv(s, buf, sizeof(buf) - 1, 0);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    return strncmp(buf, "HTTP/1.", 7) == 0 && strstr(buf, " 200") != NULL;
}

static SOCKET tcp_connect(const struct sockaddr_in *to)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET)
        return INVALID_SOCKET;
    if (connect(s, (const struct sockaddr *)to, sizeof(*to)) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static struct sockaddr_in make_addr(const char *ip, int port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = inet_addr(ip);
    return a;
}

/* recvfrom with a timeout so a broken hook fails the test instead of hanging. */
static int recv_timeout(SOCKET s, char *buf, int len, struct sockaddr_in *from)
{
    fd_set rf;
    struct timeval tv = {4, 0};
    int fl = (int)sizeof(*from);
    FD_ZERO(&rf);
    FD_SET(s, &rf);
    if (select(0, &rf, NULL, NULL, &tv) <= 0)
        return -1;
    return recvfrom(s, buf, len, 0, (struct sockaddr *)from, &fl);
}

static void test_tcp(int http_port)
{
    struct hostent *he;
    struct sockaddr_in a;
    SOCKET s;
    unsigned pseudo;

    printf("tcp\n");

    /* name -> pseudo address, then connect: the proxy must see the NAME */
    he = gethostbyname("remote.test");
    CHECK(he != NULL, "gethostbyname(remote.test) returns a pseudo address");
    if (he) {
        memcpy(&pseudo, he->h_addr_list[0], 4);
        CHECK((pseudo & 0xFFFF) == 0, "pseudo address has the 0.0.x.y form");
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((u_short)http_port);
        memcpy(&a.sin_addr, he->h_addr_list[0], 4);
        s = tcp_connect(&a);
        CHECK(s != INVALID_SOCKET, "connect to pseudo address succeeds via proxy");
        if (s != INVALID_SOCKET) {
            CHECK(http_get(s), "HTTP 200 through the proxied tunnel (by name)");
            closesocket(s);
        }
    }

    /* plain public IP: proxied, proxy sees the IP */
    a = make_addr("203.0.113.5", http_port);
    s = tcp_connect(&a);
    CHECK(s != INVALID_SOCKET, "connect to 203.0.113.5 succeeds via proxy");
    if (s != INVALID_SOCKET) {
        CHECK(http_get(s), "HTTP 200 through the proxied tunnel (by IP)");
        closesocket(s);
    }

    /* loopback is a built-in direct destination: must NOT touch the proxy */
    a = make_addr("127.0.0.1", http_port);
    s = tcp_connect(&a);
    CHECK(s != INVALID_SOCKET, "loopback connect succeeds directly");
    if (s != INVALID_SOCKET) {
        CHECK(http_get(s), "HTTP 200 over the direct connection");
        closesocket(s);
    }
}

static void test_udp(int udp_echo_port)
{
    SOCKET s;
    struct sockaddr_in to, from;
    struct hostent *he;
    char buf[64];
    int n;

    printf("udp\n");

    /* sendto/recvfrom to a public IP: wrapped for the relay, echoed back */
    s = socket(AF_INET, SOCK_DGRAM, 0);
    to = make_addr("198.51.100.7", 5300);
    n = sendto(s, "ping", 4, 0, (struct sockaddr *)&to, sizeof(to));
    CHECK(n == 4, "sendto returns the payload length");
    memset(buf, 0, sizeof(buf));
    n = recv_timeout(s, buf, sizeof(buf), &from);
    CHECK(n == 9 && memcmp(buf, "ECHO:ping", 9) == 0, "recvfrom unwraps the relayed reply");
    CHECK(from.sin_addr.s_addr == to.sin_addr.s_addr && from.sin_port == to.sin_port,
          "recvfrom reports the original destination as the source");
    closesocket(s);

    /* destination given by (pseudo) name: the relay must be told the name,
     * and the reply's source must map back to the same pseudo address */
    s = socket(AF_INET, SOCK_DGRAM, 0);
    he = gethostbyname("udp.remote.test");
    if (he) {
        memset(&to, 0, sizeof(to));
        to.sin_family = AF_INET;
        to.sin_port = htons(5302);
        memcpy(&to.sin_addr, he->h_addr_list[0], 4);
        sendto(s, "dns", 3, 0, (struct sockaddr *)&to, sizeof(to));
        memset(buf, 0, sizeof(buf));
        n = recv_timeout(s, buf, sizeof(buf), &from);
        CHECK(n == 8 && memcmp(buf, "ECHO:dns", 8) == 0, "named UDP destination works");
        CHECK(from.sin_addr.s_addr == to.sin_addr.s_addr && from.sin_port == to.sin_port,
              "reply source maps back to the pseudo address");
    } else {
        CHECK(0, "gethostbyname(udp.remote.test)");
    }
    closesocket(s);

    /* connected UDP: connect + send/recv */
    s = socket(AF_INET, SOCK_DGRAM, 0);
    to = make_addr("203.0.113.9", 5301);
    CHECK(connect(s, (struct sockaddr *)&to, sizeof(to)) == 0, "connect() on a UDP socket");
    n = send(s, "x", 1, 0);
    CHECK(n == 1, "send() on a connected UDP socket");
    memset(buf, 0, sizeof(buf));
    {
        fd_set rf; struct timeval tv = {4, 0};
        FD_ZERO(&rf); FD_SET(s, &rf);
        n = (select(0, &rf, NULL, NULL, &tv) > 0) ? recv(s, buf, sizeof(buf), 0) : -1;
    }
    CHECK(n == 6 && memcmp(buf, "ECHO:x", 6) == 0, "recv() on a connected UDP socket unwraps");
    closesocket(s);

    /* loopback UDP is direct: plain echo, no ECHO: prefix, never via relay */
    s = socket(AF_INET, SOCK_DGRAM, 0);
    to = make_addr("127.0.0.1", udp_echo_port);
    sendto(s, "d", 1, 0, (struct sockaddr *)&to, sizeof(to));
    memset(buf, 0, sizeof(buf));
    n = recv_timeout(s, buf, sizeof(buf), &from);
    CHECK(n == 1 && buf[0] == 'd', "loopback UDP goes direct (not relayed)");
    closesocket(s);
}

/* Spawn ourselves; the child never loads inject.dll — it must arrive via the
 * CreateProcess hook of this process. */
static void test_child(void)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    char *http_port = getenv("SMOKE_HTTP_PORT");

    printf("child process\n");
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(cmd, sizeof(cmd), "\"%s\" --child %s", exe, http_port ? http_port : "0");
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcess of the child");
        return;
    }
    WaitForSingleObject(pi.hProcess, 20000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(code == 0, "child's connect went through the proxy (injected by the hook)");
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    int http_port, udp_port;

    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (argc >= 3 && strcmp(argv[1], "--child") == 0) {
        struct sockaddr_in a;
        SOCKET s;
        http_port = atoi(argv[2]);
        a = make_addr("203.0.113.77", http_port);     /* distinct marker address */
        s = tcp_connect(&a);
        if (s == INVALID_SOCKET) { printf("child: connect failed\n"); return 1; }
        if (!http_get(s))        { printf("child: no HTTP reply\n");  return 2; }
        closesocket(s);
        printf("child: ok\n");
        return 0;
    }

    if (argc < 4) {
        fprintf(stderr, "usage: %s <inject.dll> <http_port> <udp_echo_port>\n", argv[0]);
        return 2;
    }
    http_port = atoi(argv[2]);
    udp_port  = atoi(argv[3]);

    if (!LoadLibraryA(argv[1])) {
        fprintf(stderr, "cannot load %s (error %lu)\n", argv[1], GetLastError());
        return 2;
    }
    printf("inject.dll loaded\n");

    test_tcp(http_port);
    test_udp(udp_port);
    test_child();

    printf("\n%s (%d failed)\n", g_fail ? "FAILED" : "PASSED", g_fail);
    return g_fail ? 1 : 0;
}
