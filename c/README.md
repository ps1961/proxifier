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
| `Socks5Proxy.pas` UDP + `proxy32.dpr` send/recv | `src/sc_udp.*`, `win/sc_wshook.c` | ✅ SOCKS5 UDP ASSOCIATE, hooked |
| `Socks5Proxy.pas` Bind/Accept    | `src/sc_bind.*`      | ✅ SOCKS5 BIND (library API) |

### SOCKS5 UDP and BIND

**UDP ASSOCIATE** (`include/sc_udp.h`). `sc_udp_open()` / `sc_udp_attach()` open
a TCP control connection to the last hop and associate a UDP socket;
`sc_udp_sendto()` / `sc_udp_recvfrom()` wrap and unwrap datagrams (RFC 1928 §7,
IPv4 and domain-name addresses in both directions). The association ends when
the control connection closes, which `sc_udp_alive()` detects.

In the hooked process (`inject.dll`), when the chain ends in a SOCKS5 server,
UDP to proxied destinations goes through the relay: `sendto`/`recvfrom`,
blocking `WSASendTo`/`WSARecvFrom`, and connected UDP (`connect` + `send`/`recv`).
The application's own socket is the one associated. Names resolved to pseudo
addresses reach the relay as domain names. `udp_hack = 1` in `[main]` advertises
`0.0.0.0:0` for proxies behind NAT. If the last hop is not SOCKS5, UDP goes
direct (a warning is logged once), as in the original.

**BIND** (`include/sc_bind.h`): `sc_bind_open()` makes the last-hop SOCKS5
server listen for one connection and tells you where (`listen_ep`);
`sc_bind_accept()` waits for the peer; the control socket then carries its data.

Differences from the original, on purpose:
- The original unwrapped every relayed datagram assuming a fixed 10-byte header,
  which broke when the relay answered with a domain address; this parses the
  header properly. Fragments (`FRAG != 0`, optional in the RFC) are dropped.
- Datagrams that do not come from the relay (a direct LAN peer) are delivered
  untouched, and ones from anywhere else are never mistaken for relayed data.
- The control connection goes through the *whole* chain to the last hop. The UDP
  datagrams themselves go straight to that hop's relay — UDP cannot be tunnelled
  through earlier TCP-only hops (the original connected to the last SOCKS5
  directly, ignoring the chain).

Limits: overlapped `WSASendTo`/`WSARecvFrom` on a proxied UDP socket are refused
with `WSAEOPNOTSUPP` (failing closed rather than leaking around the proxy);
`WSASendMsg`/`WSARecvMsg` and `WSASend`/`WSARecv` on UDP sockets are not
tunnelled. **BIND is a library API only**: as in the original (`force_bind` was
never enabled), `bind`/`listen`/`accept` in a hooked process are not redirected.

### GUI: the "SockCap Control" window

`sockcap_gui.exe` is a Win32 app in the style of SocksCap's control window: a list
of **profiles** — saved programs, one icon each (taken from the program's exe) —
with the classic buttons:

| Button / menu | What it does |
|---------------|--------------|
| **New...**    | add a profile: name, program (Browse...), arguments, working directory. An empty name is filled from the file name. |
| **Delete**    | remove the selected profile (asks first; Delete key also works) |
| **Change...** | edit the selected profile |
| **Save Profiles** | write the list to disk; only enabled when something changed. Closing with unsaved changes asks. |
| **Run Socksified!** | start the selected program with `inject.dll` loaded, so its traffic goes through the proxy chain (also: double-click, Enter) |
| File > Proxy settings... | the proxy chain, timeout, log level and remote-DNS mode (OK saves, Cancel discards) |
| View | Large Icons / Small Icons / List / Details; remembered |
| Help > About | version and license |

Delete, Change and Run are greyed out until a profile is selected. "Run Socksified!"
refuses to start if no proxy server is enabled (the program would have no way out).

Profiles live in `%APPDATA%\SockCap\profiles.conf` (a plain INI file, one `[profile]`
block each; override with `SOCKCAP_PROFILES`), the proxy chain in `sockcap.conf` next to
the exe (override with `SOCKCAP_CONFIG`). The injected DLL reads the same chain. The
profile model is portable C (`src/sc_profiles.*`) and unit-tested on Linux.
Build: `make gui CROSS=x86_64-w64-mingw32-`.

Limits: the 64-bit build can only socksify 64-bit programs (a 32-bit target is
reported and not started); paths are in the ANSI code page.

### Not ported (deliberately)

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
make test        # native only; 158 checks, no external network needed
```

Covers base64 (RFC 4648 vectors), direct/CIDR rules, NTLM (NT response checked
against an independent implementation), config save/load round-trip, and the
SOCKS5 (incl. user/pass auth and refusal), SOCKS4/4a and HTTP CONNECT (Basic,
NTLM, error) handshakes against in-process mock servers, plus a 2-hop chain over
real loopback TCP. UDP is tested against a live mock relay that also sends
datagrams a client must drop (foreign source address, fragments); BIND against
a mock that listens, accepts and refuses at each step. Notable regressions it
guards: a CIDR suffix is a prefix length (`10.0.0.0/8` covers all of 10.x), and
bytes the server sends right after an HTTP `200` stay readable (the tunnel is
not over-read).

### Windows layer under Wine

```bash
make wine-test CROSS=x86_64-w64-mingw32-      # needs wine64 and python3
```

Runs `tests/win_smoke.exe` with `inject.dll` loaded against mock SOCKS5/HTTP/UDP
servers on loopback and checks both what the program got and what the proxy
saw: TCP by name (pseudo-DNS) and by IP, loopback staying direct, UDP
sendto/recvfrom, named and connected UDP, direct UDP, and a child process
being captured through the `CreateProcess` hook. Wine is not Windows, so this
is strong evidence, not proof: run it (`python3 tests/win_smoke.py <dir>`) and
try the GUI on a real Windows machine before relying on the build. The
asynchronous `WSAAsyncSelect` path is not covered by it.

The profile window has its own check:

```bash
make wine-gui-test CROSS=x86_64-w64-mingw32-    # needs wine64, Xvfb and mingw
```

It shows the real window on a virtual display (nothing appears on your desktop) and
drives it with window messages (`tests/gui_drive.c`): New (validation, duplicate
names, Cancel), Change, Delete with confirmation, Save Profiles, the View menu,
closing with unsaved changes, reopening to see the file read back — and **Run
Socksified!** on a small program (`tests/win_target.c`) that never loads the DLL
itself: a mock SOCKS5 server must see its connection and the program must get an
HTTP reply back through the chain.

And the graphical installer/uninstaller:

```bash
make wine-installer-test CROSS=x86_64-w64-mingw32-    # builds the installer first; needs wine64, Xvfb and mingw
```

In a throw-away Wine prefix on a virtual display it walks the wizard by control ids
(`tests/installer_drive.c`, so any installer language works): license, components
(Back/Next), a typed install folder, install; checks the files and the registry
`InstallDir`, starts the installed `sockcap_gui.exe`, then runs the uninstaller
wizard and checks the folder, the registry key and `SOCKCAP_CONFIG` are gone.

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
