/*
 * win_target.c — a tiny program to run "socksified" from a profile.
 *
 *   win_target.exe <ip> <port> <outfile>
 *
 * Opens a plain TCP connection to ip:port, does an HTTP GET and writes "OK" (or
 * "FAIL") to outfile. It does NOT load inject.dll itself: if its connection
 * goes through the proxy, SockCap's "Run Socksified!" injected the DLL.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int run(const char *ip, int port)
{
    WSADATA w;
    SOCKET s;
    struct sockaddr_in a;
    char buf[256];
    int n;

    WSAStartup(MAKEWORD(2, 2), &w);
    s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = inet_addr(ip);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0)
        return 0;
    send(s, "GET / HTTP/1.0\r\n\r\n", 18, 0);
    n = recv(s, buf, sizeof(buf) - 1, 0);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    return strstr(buf, " 200") != NULL;
}

int main(int argc, char **argv)
{
    int ok;
    FILE *f;
    if (argc < 4)
        return 2;
    ok = run(argv[1], atoi(argv[2]));
    f = fopen(argv[3], "w");
    if (f) { fputs(ok ? "OK" : "FAIL", f); fclose(f); }
    return ok ? 0 : 1;
}
