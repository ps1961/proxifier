#!/usr/bin/env python3
"""
Runtime smoke test for the Windows interception layer (inject.dll).

Starts, on loopback: a mock SOCKS5 server (CONNECT + UDP ASSOCIATE with an echo
relay), an HTTP server and a plain UDP echo server; then runs win_smoke.exe
(under Wine, or natively on Windows) with inject.dll loaded and checks both what
the program saw and what the proxy saw.

    python3 tests/win_smoke.py build/win [--wine wine64]

Exit status 0 = everything passed.
"""
import argparse
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import http.server

EVENTS = []                       # what the mock proxy observed
LOCK = threading.Lock()


def note(ev):
    with LOCK:
        EVENTS.append(ev)


def recv_n(sock, n):
    buf = b""
    while len(buf) < n:
        d = sock.recv(n - len(buf))
        if not d:
            raise EOFError
        buf += d
    return buf


def read_addr(sock, atyp):
    if atyp == 1:
        return socket.inet_ntoa(recv_n(sock, 4))
    if atyp == 3:
        return recv_n(sock, recv_n(sock, 1)[0]).decode()
    raise ValueError("atyp %d" % atyp)


def pack_addr(host):
    try:
        return b"\x01" + socket.inet_aton(host)
    except OSError:
        h = host.encode()
        return b"\x03" + bytes([len(h)]) + h


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def udp_relay(us, ctrl):
    """Echo relay: reply 'ECHO:'+payload, source address = the destination."""
    us.settimeout(0.5)
    ctrl.setblocking(False)
    while True:
        try:
            if ctrl.recv(1) == b"":
                return                      # control connection closed
        except BlockingIOError:
            pass
        except OSError:
            return
        try:
            pkt, cli = us.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            return
        if len(pkt) < 4 or pkt[2] != 0:
            continue
        atyp = pkt[3]
        if atyp == 1:
            host, off = socket.inet_ntoa(pkt[4:8]), 8
        elif atyp == 3:
            n = pkt[4]
            host, off = pkt[5:5 + n].decode(), 5 + n
        else:
            continue
        port = struct.unpack("!H", pkt[off:off + 2])[0]
        payload = pkt[off + 2:]
        note("udp %s:%d" % (host, port))
        reply = b"\x00\x00\x00" + pack_addr(host) + struct.pack("!H", port) \
            + b"ECHO:" + payload
        us.sendto(reply, cli)


def handle_socks(c, http_port):
    try:
        v = recv_n(c, 2)
        recv_n(c, v[1])
        c.sendall(b"\x05\x00")
        h = recv_n(c, 4)
        host = read_addr(c, h[3])
        port = struct.unpack("!H", recv_n(c, 2))[0]
        if h[1] == 1:                                   # CONNECT
            note("connect %s:%d" % (host, port))
            try:
                up = socket.create_connection(("127.0.0.1", http_port), 5)
            except OSError:
                c.sendall(b"\x05\x05\x00\x01" + b"\0" * 6)
                return
            c.sendall(b"\x05\x00\x00\x01" + b"\0" * 6)
            threading.Thread(target=pipe, args=(c, up), daemon=True).start()
            pipe(up, c)
        elif h[1] == 3:                                 # UDP ASSOCIATE
            note("assoc %s:%d" % (host, port))
            us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            us.bind(("127.0.0.1", 0))
            c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1")
                      + struct.pack("!H", us.getsockname()[1]))
            udp_relay(us, c)
            us.close()
        else:
            c.sendall(b"\x05\x07\x00\x01" + b"\0" * 6)
    except Exception as e:                              # noqa: BLE001
        note("server-error %r" % (e,))
    finally:
        try:
            c.close()
        except OSError:
            pass


def serve_socks(ls, http_port):
    while True:
        c, _ = ls.accept()
        threading.Thread(target=handle_socks, args=(c, http_port),
                         daemon=True).start()


def serve_udp_echo(us):
    while True:
        d, a = us.recvfrom(65535)
        us.sendto(d, a)


class Quiet(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def winpath(p):
    """Unix path -> Windows path as seen by Wine (Z: maps to /)."""
    p = os.path.abspath(p)
    return p if os.name == "nt" else "Z:" + p.replace("/", "\\")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("build_dir")
    ap.add_argument("--wine", default="wine64")
    ap.add_argument("--timeout", type=int, default=180)
    args = ap.parse_args()

    dll = os.path.join(args.build_dir, "inject.dll")
    exe = os.path.join(args.build_dir, "win_smoke.exe")
    for f in (dll, exe):
        if not os.path.exists(f):
            sys.exit("missing %s (build it first)" % f)

    # loopback servers
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 0))
    ls.listen(16)
    socks_port = ls.getsockname()[1]

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    http_port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    ue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ue.bind(("127.0.0.1", 0))
    udp_port = ue.getsockname()[1]
    threading.Thread(target=serve_udp_echo, args=(ue,), daemon=True).start()
    threading.Thread(target=serve_socks, args=(ls, http_port), daemon=True).start()

    with tempfile.TemporaryDirectory() as tmp:
        log = os.path.join(tmp, "inject.log")
        conf = os.path.join(tmp, "sockcap.conf")
        with open(conf, "w") as f:
            f.write("[main]\nlog_level = 0xFFFFFFFF\nlog_file = %s\n"
                    "timeout_ms = 5000\nresolve_dns = 2\n\n"
                    "[proxy]\nserver = 127.0.0.1\nport = %d\nversion = 5\n"
                    "in_use = 1\n" % (winpath(log), socks_port))

        env = dict(os.environ)
        env.update(SOCKCAP_CONFIG=winpath(conf), SMOKE_HTTP_PORT=str(http_port),
                   WINEDEBUG="-all", DISPLAY="")
        # a persistent prefix (inside the build dir) avoids re-initialising Wine
        # on every run and wineserver noise from a vanished temp dir
        env.setdefault("WINEPREFIX", os.path.abspath(
            os.path.join(args.build_dir, "wineprefix")))

        cmd = [exe, winpath(dll), str(http_port), str(udp_port)]
        if os.name != "nt":
            cmd = [args.wine] + [cmd[0]] + cmd[1:]
        print("running:", " ".join(cmd))
        try:
            r = subprocess.run(cmd, env=env, timeout=args.timeout)
            rc = r.returncode
        except subprocess.TimeoutExpired:
            rc = -1
            print("TIMEOUT")

        print("\n--- what the proxy saw ---")
        with LOCK:
            seen = list(EVENTS)
        for e in seen:
            print("  ", e)

        problems = []
        if rc != 0:
            problems.append("win_smoke.exe exited with %s" % rc)

        def need(ev):
            if ev not in seen:
                problems.append("proxy never saw: %s" % ev)

        need("connect remote.test:%d" % http_port)        # by name, not resolved
        need("connect 203.0.113.5:%d" % http_port)        # by IP
        need("connect 203.0.113.77:%d" % http_port)       # from the child process
        need("udp 198.51.100.7:5300")
        need("udp udp.remote.test:5302")                  # name passed to relay
        need("udp 203.0.113.9:5301")                      # connected UDP
        if sum(1 for e in seen if e.startswith("assoc ")) < 3:
            problems.append("expected >= 3 UDP associations")
        for e in seen:
            if "127.0.0.1" in e and (e.startswith("connect") or e.startswith("udp")):
                problems.append("direct traffic leaked to the proxy: %s" % e)
            if e.startswith("server-error"):
                problems.append(e)

        if problems:
            print("\n--- PROBLEMS ---")
            for p in problems:
                print("  *", p)
            if os.path.exists(log):
                print("\n--- inject.dll log (tail) ---")
                with open(log, errors="replace") as f:
                    print("".join(f.readlines()[-40:]))
            print("\nSMOKE TEST FAILED")
            return 1

    print("\nSMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
