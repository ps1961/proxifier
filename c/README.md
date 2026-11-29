# SockCap — C port

A C port of the **proxy32** engine from FreeCap/SockCap (originally Delphi,
(c) 2003–2005 Max Artemev / MC NTT). This is the network core of the
proxifier: it dials a destination through a chain of SOCKS/HTTP proxies.

The code is portable C99 and builds both natively on Linux and as a Windows
binary via MinGW-w64 (32- or 64-bit).

## What is ported

| Original unit (Delphi)        | C module            | Status |
|-------------------------------|---------------------|--------|
| `loger.pas` / log levels      | `sc_log.*`          | ✅ |
| `AbstractProxy.pas` (IO loop)  | `sc_net.*`          | ✅ (select-based send/recv) |
| `base64.pas` (HTTP auth)       | `sc_base64.*`       | ✅ (encode) |
| `direct_addr.pas`              | `sc_direct.*`       | ✅ (CIDR bypass rules) |
| `Socks5Proxy.pas` (CONNECT)    | `sc_socks5.*`       | ✅ (incl. user/pass auth) |
| `Socks4Proxy.pas`              | `sc_socks4.*`       | ✅ (SOCKS4 + SOCKS4a) |
| `HTTPProxy.pas`                | `sc_http.*`         | ✅ (CONNECT + Basic auth) |
| `sockschain.pas` / `Proxy.pas` | `sc_chain.*`        | ✅ (sequential chain dialer) |
| `cfg.pas` + reg/xml config     | `sc_config.*`       | ➜ replaced by one INI format |

### WinSock interception layer (Windows-only, `win/`)

| Original unit (Delphi)           | C module          | Status |
|----------------------------------|-------------------|--------|
| `inject/dns.pas` (TAllocatedHosts) | `win/sc_dns.*`   | ✅ pseudo-DNS, remote resolution |
| `inject/hook.pas` (IAT patch)     | `win/sc_iathook.*` | ✅ IAT hooking (NT path) |
| `inject/ws_hook.pas` (connect/DNS)| `win/sc_wshook.*` | ✅ connect/WSAConnect/gethostbyname/getaddrinfo |
| `inject/inject.dpr` + InitModule  | `win/sc_inject.c` | ✅ `DllMain`, config load, install |
| `SuspendInject.pas`/`Injector.pas`| `tools/sc_launch.c` + `win/sc_injectproc.*` | ✅ launcher: suspend-create + inject |
| `Hook_CreateProcessA/W` (hook_func.pas) | `win/sc_prochook.*` | ✅ child-process capture |

Build it (MinGW): `make dll CROSS=x86_64-w64-mingw32-` → `build/win/inject.dll`.
The proxy engine is linked straight into the DLL (no separate `proxy32.dll`).
Config path comes from `%SOCKCAP_CONFIG%` (or `%FreeCAPConfigFile%`), log from
`%SOCKCAP_LOGFILE%`.

Child processes are captured automatically: inject.dll hooks `CreateProcessA/W`,
so any process the target spawns is started suspended, injected, then resumed —
whole process trees get proxified. (Cross-bitness children, e.g. a 64-bit app
spawning a 32-bit child, can't take the same-bitness DLL and are left to run
directly.)

Non-blocking / `WSAAsyncSelect` clients are handled asynchronously: the chain
handshake runs on a worker thread and an `FD_CONNECT` notification is posted to
the client window when it completes (port of `Proxy.pas`' `TProxyItem`). Late-
bound and packed programs stay hooked because `LoadLibrary*`/`GetProcAddress`
are hooked too (`win/sc_apihook.*`) — the portable stand-in for the original's
inline EAT trampoline.

### Additional feature coverage

| Original unit (Delphi)           | C module             | Status |
|----------------------------------|----------------------|--------|
| `Proxy.pas` async (`TProxyItem`) | `win/sc_connmgr.*`   | ✅ worker-thread connect + FD_CONNECT |
| `export_hook.pas` (EAT)          | `win/sc_apihook.*`   | ✅ portable IAT-based equivalent |
| `ntlmmsgs.pas` + `Encryption.pas`| `src/sc_ntlm.*`      | ✅ NTLMv1 (MD4+DES), verified vs. passlib |
| `config.dfm` / `Main.dfm` (VCL)  | `win/gui/*`          | ✅ Win32 dialog GUI |

### GUI

`sockcap_gui.exe` — a Win32 dialog app to edit the proxy chain and settings and
launch a program through it. Build: `make gui CROSS=x86_64-w64-mingw32-`.

### Not ported (deliberately)

- **SOCKS5 UDP association / BIND** — the TCP CONNECT path is complete.
- The original's **inline EAT trampoline** with a length-disassembler and the
  **Win9x "cheater mode"** (32-bit, opcode-level) — replaced by the portable
  IAT approach above, which also works on x64.

## Build

```bash
make                                  # native (Linux):   build/native/sc_forward + libsockcap.a
make CROSS=x86_64-w64-mingw32-        # Windows 64-bit:   build/win/sc_forward.exe
make CROSS=i686-w64-mingw32-          # Windows 32-bit
```

Each toolchain writes to its own `build/<tag>` directory (`native` / `win`), so
you can switch between them without `make clean`.

## Tests

```bash
make test        # native only; 72 checks, no external network needed
```

Covers base64 (RFC 4648 vectors), direct/CIDR rules, NTLM (NT response checked
against an independent implementation), config save/load round-trip, and the
SOCKS5 (incl. user/pass auth and refusal), SOCKS4/4a and HTTP CONNECT (Basic,
NTLM, error) handshakes against in-process mock servers, plus a 2-hop chain over
real loopback TCP. Notable regressions it guards: a CIDR suffix is a prefix
length (`10.0.0.0/8` covers all of 10.x), and bytes the server sends right after
an HTTP `200` stay readable (the tunnel is not over-read).

The Windows-only layer (`win/`) can only be built here, not run — it needs a
Windows machine to exercise.

## Try it

`sc_forward` is a demo driver: it listens on a local port and tunnels each
connection to a fixed destination through the configured chain.

```bash
cp sockcap.conf.example sockcap.conf   # edit your proxy chain
./build/sc_forward 8080 example.com 80 sockcap.conf
curl -H 'Host: example.com' http://127.0.0.1:8080/
```

## Capture a program's traffic (Windows)

`sockcap.exe` starts a program with `inject.dll` loaded, so all of its outbound
TCP goes through the proxy chain with no changes to the program itself.

```bash
make launcher CROSS=x86_64-w64-mingw32-        # -> build/win/sockcap.exe
```

```bat
rem on the Windows machine, inject.dll next to sockcap.exe:
sockcap.exe --config sockcap.conf --wait "C:\Windows\System32\curl.exe" https://example.com
```

Options: `--config <file>` sets `%SOCKCAP_CONFIG%` for the target, `--dll <path>`
overrides the DLL location (default: next to `sockcap.exe`), `--wait` waits for
the program and returns its exit code. Launcher and target must be the same
bitness (the 64-bit build drives 64-bit programs).

## Windows installer

An NSIS installer packages `sockcap_gui.exe`, `sockcap.exe`, `inject.dll`,
`sc_forward.exe`, the example config
and docs, writes Add/Remove Programs metadata, adds Start Menu shortcuts and can
set `SOCKCAP_CONFIG` machine-wide.

```bash
make installer CROSS=x86_64-w64-mingw32-      # -> build/win/SockCap-Setup-<ver>.exe
make installer CROSS=x86_64-w64-mingw32- VERSION=0.2.0
```

Needs `makensis` (NSIS 3.x; on Debian/Ubuntu `apt install nsis`). The script is
[installer/sockcap.nsi](installer/sockcap.nsi); it installs to
`Program Files\SockCap`, requires 64-bit Windows, and never overwrites an
existing `sockcap.conf` on upgrade.

## Library API

Link against `libsockcap.a` and use `sc_chain_connect()`:

```c
#include "sc_proxy.h"

sc_chain ch;
sc_chain_init(&ch);
sc_proxy_item px = {0};
strcpy(px.server, "127.0.0.1"); px.port = 1080;
px.version = SC_PROXY_SOCKS5;   px.in_use = 1;
sc_chain_add(&ch, &px);

sc_net_init();
sc_socket_t s = sc_chain_connect(&ch, "example.com", 80, 10000);
/* s is now a socket connected to example.com:80 via the chain */
```

## Config format

See `sockcap.conf.example`. Each `[proxy]` block adds one hop; hops are chained
top to bottom. `[direct]` lists addresses/ports that bypass the chain.
