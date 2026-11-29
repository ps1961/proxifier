# SockCap — C port of the proxy32 engine (SOCKS4/4a, SOCKS5, HTTP CONNECT,
# proxy chains, direct-address rules).
#
# Native build (Linux):      make
# Cross build for Windows:   make CROSS=x86_64-w64-mingw32-   (64-bit)
#                            make CROSS=i686-w64-mingw32-     (32-bit)
#
# Objects for each toolchain live in their own build/<tag> directory, so you
# can switch between native and MinGW without a `make clean` in between.

CROSS   ?=
CC       = $(CROSS)gcc
AR       = $(CROSS)ar
WINDRES  = $(CROSS)windres

CFLAGS  ?= -O2 -g
CFLAGS  += -std=c99 -Wall -Wextra -Iinclude
LDFLAGS ?=

# Winsock + a per-toolchain output directory.
ifneq (,$(findstring mingw,$(CROSS)))
  LDLIBS += -lws2_32
  EXE     = .exe
  TAG     = win
else
  EXE =
  TAG = native
endif

BUILD = build/$(TAG)
LIB   = $(BUILD)/libsockcap.a

LIB_SRC = \
  src/sc_log.c \
  src/sc_net.c \
  src/sc_base64.c \
  src/sc_direct.c \
  src/sc_socks5.c \
  src/sc_socks4.c \
  src/sc_http.c \
  src/sc_chain.c \
  src/sc_bind.c \
  src/sc_udp.c \
  src/sc_config.c \
  src/sc_ntlm.c \
  src/sc_profiles.c

LIB_OBJ = $(LIB_SRC:src/%.c=$(BUILD)/%.o)

TOOL = $(BUILD)/sc_forward$(EXE)

# WinSock interception DLL (Windows / MinGW only).
WIN_SRC = \
  win/sc_dns.c \
  win/sc_iathook.c \
  win/sc_wshook.c \
  win/sc_connmgr.c \
  win/sc_apihook.c \
  win/sc_injectproc.c \
  win/sc_prochook.c \
  win/sc_inject.c
DLL = $(BUILD)/inject.dll

# Launcher (Windows / MinGW only): starts a program with inject.dll loaded.
LAUNCHER = $(BUILD)/sockcap.exe

# GUI (Windows / MinGW only).
GUI = $(BUILD)/sockcap_gui.exe

MAKENSIS ?= makensis
VERSION  ?= 0.1.0
INSTALLER = $(BUILD)/SockCap-Setup-$(VERSION).exe

.PHONY: all clean dll launcher gui installer test wine-test wine-gui-test wine-installer-test
all: $(TOOL)

# Regression tests for the portable core (native Linux build only).
TEST = $(BUILD)/test_core

$(TEST): tests/test_core.c $(LIB)
	@case "$(TAG)" in native) ;; *) echo "error: tests run natively; use plain 'make test'"; exit 1;; esac
	$(CC) $(CFLAGS) $< -o $@ -L$(BUILD) -lsockcap $(LDFLAGS)

test: $(TEST)
	$(TEST)

# Runtime smoke test of the Windows layer under Wine (or on Windows). Needs a
# MinGW build:  make wine-test CROSS=x86_64-w64-mingw32-
SMOKE = $(BUILD)/win_smoke.exe

$(SMOKE): tests/win_smoke.c
	@case "$(TAG)" in win) ;; *) echo "error: use  make wine-test CROSS=x86_64-w64-mingw32-"; exit 1;; esac
	$(CC) $(CFLAGS) $< -o $@ -lws2_32

WINE ?= wine64
wine-test: $(DLL) $(SMOKE)
	python3 -I tests/win_smoke.py $(BUILD) --wine $(WINE)

# The "SockCap Control" profile window under Wine on a virtual display (needs wine64, Xvfb and mingw):
#   make wine-gui-test CROSS=x86_64-w64-mingw32-
wine-gui-test: $(DLL) $(GUI)
	python3 -I tests/win_gui_check.py $(BUILD)

# The graphical installer/uninstaller wizard under Wine on a virtual display (needs wine64, Xvfb and mingw):
#   make wine-installer-test CROSS=x86_64-w64-mingw32-
wine-installer-test: installer
	python3 -I tests/win_installer_check.py $(BUILD)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(LIB_OBJ)
	$(AR) rcs $@ $^

$(TOOL): tools/sc_forward.c $(LIB)
	$(CC) $(CFLAGS) $< -o $@ -L$(BUILD) -lsockcap $(LDFLAGS) $(LDLIBS)

# Build the injection DLL. Requires a MinGW cross/native toolchain, e.g.:
#   make dll CROSS=x86_64-w64-mingw32-
$(DLL): $(WIN_SRC) $(LIB)
	@case "$(TAG)" in win) ;; *) echo "error: 'dll' needs MinGW, e.g. make dll CROSS=x86_64-w64-mingw32-"; exit 1;; esac
	$(CC) -shared $(CFLAGS) -Iwin $(WIN_SRC) -o $@ \
	    -L$(BUILD) -lsockcap -lws2_32 -limagehlp $(LDFLAGS)

dll: $(DLL)

# Build the launcher (MinGW only). Shares the injector with the DLL.
$(LAUNCHER): tools/sc_launch.c win/sc_injectproc.c
	@case "$(TAG)" in win) ;; *) echo "error: 'launcher' needs MinGW, e.g. make launcher CROSS=x86_64-w64-mingw32-"; exit 1;; esac
	$(CC) $(CFLAGS) -Iwin -mconsole tools/sc_launch.c win/sc_injectproc.c -o $@ $(LDFLAGS)

launcher: $(LAUNCHER)

# Build the GUI (MinGW only): windres the resources, link the core + injector.
$(BUILD)/sockcap_gui_res.o: win/gui/sockcap_gui.rc win/gui/resource.h win/gui/sockcap_gui.manifest | $(BUILD)
	@case "$(TAG)" in win) ;; *) echo "error: 'gui' needs MinGW, e.g. make gui CROSS=x86_64-w64-mingw32-"; exit 1;; esac
	$(WINDRES) --include-dir win/gui win/gui/sockcap_gui.rc -O coff -o $@

$(GUI): win/gui/sockcap_gui.c win/sc_injectproc.c $(BUILD)/sockcap_gui_res.o $(LIB)
	@case "$(TAG)" in win) ;; *) echo "error: 'gui' needs MinGW, e.g. make gui CROSS=x86_64-w64-mingw32-"; exit 1;; esac
	$(CC) $(CFLAGS) -Iwin -mwindows win/gui/sockcap_gui.c win/sc_injectproc.c \
	    $(BUILD)/sockcap_gui_res.o -o $@ -L$(BUILD) -lsockcap \
	    -lcomctl32 -lcomdlg32 -lshell32 -lole32 -lws2_32 $(LDFLAGS)

gui: $(GUI)

# Package the Windows binaries into an NSIS installer. Builds the required
# Windows artifacts first (needs a MinGW toolchain), e.g.:
#   make installer CROSS=x86_64-w64-mingw32-
installer: $(TOOL) $(DLL) $(LAUNCHER) $(GUI)
	$(MAKENSIS) -DVERSION=$(VERSION) -DBUILDDIR="../$(BUILD)" installer/sockcap.nsi
	@echo "Installer: $(INSTALLER)"

clean:
	rm -rf build
