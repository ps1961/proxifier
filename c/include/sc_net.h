/*
 * sc_net.h — portable socket helpers.
 *
 * Wraps the small amount of platform difference between BSD sockets
 * (Linux) and Winsock2 (Windows) so the proxy protocol code stays clean.
 */
#ifndef SC_NET_H
#define SC_NET_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#  include <winsock2.h>
#  include <ws2tcpip.h>
   typedef SOCKET sc_socket_t;
#  define SC_INVALID_SOCKET INVALID_SOCKET
#else
#  include <sys/socket.h>
#  include <netinet/in.h>
#  include <arpa/inet.h>
#  include <netdb.h>
   typedef int sc_socket_t;
#  define SC_INVALID_SOCKET (-1)
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* One-time startup/shutdown (WSAStartup on Windows, no-op elsewhere). */
int  sc_net_init(void);
void sc_net_cleanup(void);

void sc_net_close(sc_socket_t s);

/* Strict dotted-quad parse ("a.b.c.d", nothing else). Unlike inet_addr() it
 * rejects forms like "1" or "0x7f.1", so it can tell a hostname from an IP.
 * Returns 0 on success and stores the network-order address in *out_addr. */
int  sc_parse_ipv4(const char *s, uint32_t *out_addr);

/* Resolve host (name or dotted IPv4) to a network-order IPv4 address.
 * Returns 0 on success and stores the address in *out_addr. */
int sc_resolve_ipv4(const char *host, uint32_t *out_addr);

/* Blocking TCP connect to addr(network order):port(host order), with a
 * timeout in milliseconds. Returns a connected socket or SC_INVALID_SOCKET. */
sc_socket_t sc_tcp_connect(uint32_t addr_net, uint16_t port_host,
                           int timeout_ms);

/* Connect an already-created socket s to addr:port with a timeout. On success
 * the socket is left in blocking mode. Returns 0 on success, -1 on failure.
 * Used by the WinSock hook layer, which must dial on the application's own
 * socket. */
int sc_tcp_connect_fd(sc_socket_t s, uint32_t addr_net, uint16_t port_host,
                      int timeout_ms);

/* Send exactly len bytes (loops on partial writes). Returns 0 on success. */
int sc_send_all(sc_socket_t s, const void *buf, size_t len, int timeout_ms);

/* Receive exactly len bytes (loops until len read, peer close, or timeout).
 * Returns the number of bytes read (== len on success), or -1 on error. */
int sc_recv_all(sc_socket_t s, void *buf, size_t len, int timeout_ms);

/* Receive up to len bytes (single logical read with timeout).
 * Returns bytes read, 0 on orderly close, -1 on error/timeout. */
int sc_recv_some(sc_socket_t s, void *buf, size_t len, int timeout_ms);

/* Monotonic millisecond clock (for deadlines). */
uint64_t sc_now_ms(void);

/* Format a network-order IPv4 address as "a.b.c.d" into buf. */
const char *sc_ip_str(uint32_t addr_net, char *buf, size_t buflen);

/* True if addr(network order) is a private/LAN or loopback address. */
int sc_is_lan_addr(uint32_t addr_net);

#ifdef __cplusplus
}
#endif

#endif /* SC_NET_H */
