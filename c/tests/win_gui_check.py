#!/usr/bin/env python3
"""
Check the "SockCap Control" window (profile list) of sockcap_gui.exe under Wine.

    make wine-gui-test                    (or: python3 tests/win_gui_check.py [build dir])

Needs: sockcap_gui.exe and inject.dll in the build dir (`make gui dll CROSS=x86_64-w64-mingw32-`), wine64, Xvfb and
mingw (for the two tiny helpers tests/gui_drive.c and tests/win_target.c). Anything missing -> the check is skipped.

The window is shown on a virtual display (nothing appears on your desktop) and driven with window messages, like a
mouse: New / Change / Delete / Save Profiles / Run Socksified!, the View menu, closing with unsaved changes. Checked:
  * the buttons enable and disable like in SocksCap (nothing selected -> Delete/Change/Run grey; Save only when dirty);
  * New: validation, duplicate names (case-insensitive), Cancel; Change shows the stored values; Delete asks first;
  * the profile file on disk after each step, and that a reopened window reads it back (including the view mode);
  * "Run Socksified!" really starts the program through the proxy: a mock SOCKS5 server sees its connection, and the
    program (which never loads inject.dll itself) gets an HTTP 200 back.
Wine is not Windows: strong evidence, not proof.
"""
import glob, os, re, shutil, socket, subprocess, sys, tempfile, threading, time, http.server

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BUILD = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(ROOT, "build", "win")
fails = []


def ok(c, what, extra=""):
    print(f"[{'OK  ' if c else 'FAIL'}] {what}{(': ' + str(extra)) if extra != '' else ''}", flush=True)
    if not c:
        fails.append(what)


def skip(why):
    print(f"[SKIP] profile-window check under Wine: {why}")
    sys.exit(0)


WINE = shutil.which("wine64") or shutil.which("wine")
MINGW = os.environ.get("MINGW_CC", "x86_64-w64-mingw32-gcc")
if not WINE:                                              skip("no wine64")
if not shutil.which("Xvfb"):                              skip("no Xvfb (sudo apt install xvfb)")
if not shutil.which(MINGW):                               skip(f"no {MINGW}")
for f in ("sockcap_gui.exe", "inject.dll"):
    if not os.path.exists(os.path.join(BUILD, f)):        skip(f"no {f} in {BUILD} (make gui dll CROSS=...)")

sys.dont_write_bytecode = True                             # do not leave tests/__pycache__ behind
sys.path.insert(0, HERE)
import win_smoke as ws                                    # mock SOCKS5 server, HTTP handler, EVENTS


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


W = tempfile.mkdtemp(prefix="wine_profiles_")
APP = os.path.join(W, "app")
os.makedirs(APP)
shutil.copy(os.path.join(BUILD, "sockcap_gui.exe"), APP)
shutil.copy(os.path.join(BUILD, "inject.dll"), APP)
for src, exe, libs in (("gui_drive.c", "gui_drive.exe", []), ("win_target.c", "win_target.exe", ["-lws2_32"])):
    b = subprocess.run([MINGW, "-O2", "-Wall", "-Wextra", "-o", os.path.join(W, exe), os.path.join(HERE, src)] + libs,
                       capture_output=True, text=True)
    if b.returncode:
        print(b.stderr); sys.exit(1)

disp = next((n for n in range(90, 140) if not os.path.exists(f"/tmp/.X{n}-lock") and not os.path.exists(f"/tmp/.X11-unix/X{n}")), None)
if disp is None: skip("no free X display number")
xvfb = subprocess.Popen(["Xvfb", f":{disp}", "-screen", "0", "1024x768x24", "-nolisten", "tcp"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(50):
    if os.path.exists(f"/tmp/.X11-unix/X{disp}"): break
    time.sleep(0.1)

# mock proxy + target HTTP server
http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ws.Quiet)
threading.Thread(target=http_srv.serve_forever, daemon=True).start()
HP = http_srv.server_address[1]
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("127.0.0.1", 0)); ls.listen(16)
threading.Thread(target=ws.serve_socks, args=(ls, HP), daemon=True).start()

CONF = os.path.join(W, "sockcap.conf")
with open(CONF, "w") as f:
    f.write("[main]\ntimeout_ms = 5000\n\n[proxy]\nserver = 127.0.0.1\nport = %d\nversion = 5\nin_use = 1\n" % ls.getsockname()[1])
PROFILES = os.path.join(W, "profiles.conf")
OUT = os.path.join(W, "target_out.txt")
TARGET = os.path.join(W, "win_target.exe")

ENV = dict(os.environ, DISPLAY=f":{disp}", WINEPREFIX=os.path.join(W, "prefix"), WINEDEBUG="-all",
           SOCKCAP_CONFIG=ws.winpath(CONF), SOCKCAP_PROFILES=ws.winpath(PROFILES))
DRV = os.path.join(W, "gui_drive.exe")


def drv(*a):
    return subprocess.run([WINE, DRV, *map(str, a)], env=ENV, capture_output=True, text=True, timeout=90).stdout.strip()


def state():
    m = re.search(r"count=(-?\d+) sel=(-?\d+) view=(\d+) delete=(\d) change=(\d) save=(\d) run=(\d)", drv("state"))
    return dict(zip(("count", "sel", "view", "delete", "change", "save", "run"), map(int, m.groups()))) if m else {}


def wait_for(pred, timeout=15, step=0.4):
    end = time.time() + timeout
    while time.time() < end:
        if pred(): return True
        time.sleep(step)
    return False


def gui_start():
    p = subprocess.Popen([WINE, os.path.join(APP, "sockcap_gui.exe")], env=ENV,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if drv("wait") != "found":
        p.kill(); print("[FAIL] the SockCap Control window did not appear"); sys.exit(1)
    return p


def gui_exited(p):
    return wait_for(lambda: drv("gone") == "gone", 10)


def profile_file():
    return open(PROFILES).read() if os.path.exists(PROFILES) else ""


def open_profile_dialog(button, title):
    drv("postclick", button)
    return drv("waitdlg", title) == "found"


def fill(title, name=None, path=None, args=None, workdir=None):
    for ctl, val in ((2101, name), (2102, path), (2104, args), (2105, workdir)):
        if val is not None:
            drv("dset", title, ctl, val)


gui = None
try:
    gui = gui_start()

    print("=== 1. empty window: buttons like in SocksCap ===")
    st = state()
    ok(st == dict(count=0, sel=-1, view=0, delete=0, change=0, save=0, run=0),
       "nothing saved: list empty, Delete/Change/Save/Run are grey", st)

    print("\n=== 2. New... ===")
    ok(open_profile_dialog(2002, "New profile"), "New... opens the profile dialog")
    fill("New profile", name="target", path=ws.winpath(TARGET), args=f"203.0.113.5 {HP} {ws.winpath(OUT)}")
    drv("dclick", "New profile", 1)
    wait_for(lambda: state().get("count") == 1)
    st = state()
    ok(st["count"] == 1 and st["save"] == 1, "OK adds the profile; Save Profiles becomes available", st)

    open_profile_dialog(2002, "New profile")
    fill("New profile", name="TARGET", path=ws.winpath(TARGET))
    drv("dclick", "New profile", 1)
    ok(drv("waitdlg", "SockCap") == "found", "a name used already (different case) is refused with a message")
    drv("dclick", "SockCap", 1); time.sleep(0.5)
    drv("dclick", "New profile", 2)
    time.sleep(0.8)
    ok(state()["count"] == 1, "Cancel leaves the list as it was")

    open_profile_dialog(2002, "New profile")
    fill("New profile", name="nopath", path="")
    drv("dclick", "New profile", 1)
    ok(drv("waitdlg", "SockCap") == "found", "a profile without a program is refused")
    drv("dclick", "SockCap", 1); time.sleep(0.5)
    drv("dclick", "New profile", 2); time.sleep(0.8)
    ok(state()["count"] == 1, "still one profile")

    print("\n=== 3. Save Profiles ===")
    drv("sendclick", 2005); time.sleep(0.6)
    ok(state()["save"] == 0, "after Save the button is grey again")
    txt = profile_file()
    ok("[profile]" in txt and "name    = target" in txt and f"203.0.113.5 {HP}" in txt, "the profile file has the profile")

    print("\n=== 4. selection ===")
    st = state()
    ok(st["sel"] == 0 and st["delete"] == 1 and st["change"] == 1 and st["run"] == 1,
       "the profile just added is selected, so Delete, Change and Run Socksified! are enabled", st)

    print("\n=== 5. Run Socksified! ===")
    if os.path.exists(OUT): os.remove(OUT)
    with ws.LOCK: ws.EVENTS.clear()
    drv("postclick", 2006)
    wait_for(lambda: os.path.exists(OUT) and open(OUT).read() != "", 25)
    with ws.LOCK: seen = list(ws.EVENTS)
    ok(f"connect 203.0.113.5:{HP}" in seen, "the proxy saw the program's connection (the DLL was injected)", seen)
    ok(os.path.exists(OUT) and open(OUT).read() == "OK", "the program got an HTTP 200 back through the chain",
       open(OUT).read() if os.path.exists(OUT) else "no result file")

    print("\n=== 6. Change... ===")
    ok(open_profile_dialog(2004, "Change profile"), "Change... opens the dialog")
    ok(drv("dget", "Change profile", 2101) == "target" and drv("dget", "Change profile", 2102) == ws.winpath(TARGET),
       "the dialog shows the stored name and program")
    fill("Change profile", name="renamed")
    drv("dclick", "Change profile", 1)
    wait_for(lambda: state().get("save") == 1)
    ok(state()["save"] == 1 and state()["count"] == 1, "OK applies the change and marks the list modified")
    drv("sendclick", 2005); time.sleep(0.6)
    ok("name    = renamed" in profile_file() and "name    = target" not in profile_file(), "the file has the new name")

    print("\n=== 7. View menu, saved quietly on close ===")
    drv("menu", 3014); time.sleep(0.6)                            # View > Details
    ok(state()["view"] == 1, "View > Details switches the list to report view", state())
    ok(state()["save"] == 0, "a view change alone does not mark the profiles as modified")
    drv("close")
    ok(gui_exited(gui), "the window closes without a question")
    gui.wait(timeout=20)
    ok("view = details" in profile_file(), "the chosen view was saved in the file")

    print("\n=== 8. reopen: values come back from the file; unsaved changes are asked about ===")
    gui = gui_start()
    st = state()
    ok(st["count"] == 1 and st["view"] == 1, "the profile and the Details view are restored", st)
    drv("key", 36); time.sleep(0.4)
    open_profile_dialog(2004, "Change profile")
    fill("Change profile", name="renamed2")
    drv("dclick", "Change profile", 1)
    wait_for(lambda: state().get("save") == 1)
    drv("close")
    ok(drv("waitdlg", "SockCap") == "found", "closing with unsaved changes asks 'Save changes?'")
    drv("dclick", "SockCap", 7)                                    # No
    ok(gui_exited(gui), "No closes the window")
    gui.wait(timeout=20)
    ok("renamed2" not in profile_file() and "name    = renamed" in profile_file(), "No did not save the change")

    print("\n=== 9. Delete ===")
    gui = gui_start()
    drv("key", 36); time.sleep(0.4)
    drv("postclick", 2003)
    ok(drv("waitdlg", "Delete profile") == "found", "Delete asks for confirmation")
    drv("dclick", "Delete profile", 7); time.sleep(0.8)            # No
    ok(state()["count"] == 1, "No keeps the profile")
    drv("postclick", 2003)
    drv("waitdlg", "Delete profile")
    drv("dclick", "Delete profile", 6)                             # Yes
    wait_for(lambda: state().get("count") == 0)
    st = state()
    ok(st["count"] == 0 and st["delete"] == 0 and st["run"] == 0 and st["save"] == 1,
       "Yes removes it: the buttons go grey, Save is available", st)
    drv("sendclick", 2005); time.sleep(0.6)
    ok("[profile]" not in profile_file(), "the file has no profiles left")
    drv("close")
    ok(gui_exited(gui), "the window closes (nothing left to save)")
    gui.wait(timeout=20)
finally:
    if gui is not None and gui.poll() is None:
        gui.kill()
    ws_bin = shutil.which("wineserver") or next(iter(sorted(glob.glob("/usr/lib/wine/wineserver*"))), None)
    if ws_bin:
        try: subprocess.run([ws_bin, "-k"], env=ENV, capture_output=True, timeout=20)
        except Exception: pass
    http_srv.shutdown()
    xvfb.terminate(); xvfb.wait()
    time.sleep(0.5)
    shutil.rmtree(W, ignore_errors=True)

print(f"\nRESULT: {'ALL OK' if not fails else 'FAILED: ' + str(fails)}")
sys.exit(1 if fails else 0)
