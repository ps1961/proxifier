#!/usr/bin/env python3
"""
Walk through the graphical SockCap installer and uninstaller under Wine.

    make wine-installer-test              (or: python3 tests/win_installer_check.py [build dir])

Needs: build/win/SockCap-Setup-<version>.exe (`make installer CROSS=x86_64-w64-mingw32-`), wine64, Xvfb and mingw (for
the small helper tests/installer_drive.c). Anything missing -> the check is skipped.

Everything happens in a throw-away Wine prefix on a virtual display (nothing touches your own prefix or desktop). The
wizard is driven by control ids, so it works in any installer language. Checked:
  * the pages come in order and end on the folder page (license -> components -> folder), Back/Next work;
  * a folder typed into the folder page is the one used (files, registry InstallDir);
  * the installed sockcap_gui.exe starts and shows "SockCap Control";
  * the uninstaller wizard (confirm -> progress) removes the folder, the registry key and SOCKCAP_CONFIG.
Wine is not Windows: strong evidence, not proof.
"""
import glob, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BUILD = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(ROOT, "build", "win")
fails = []


def ok(c, what, extra=""):
    print(f"[{'OK  ' if c else 'FAIL'}] {what}{(': ' + str(extra)) if extra != '' else ''}", flush=True)
    if not c:
        fails.append(what)


def skip(why):
    print(f"[SKIP] installer check under Wine: {why}")
    sys.exit(0)


WINE = shutil.which("wine64") or shutil.which("wine")
MINGW = os.environ.get("MINGW_CC", "x86_64-w64-mingw32-gcc")
if not WINE:                            skip("no wine64")
if not shutil.which("Xvfb"):            skip("no Xvfb (sudo apt install xvfb)")
if not shutil.which(MINGW):             skip(f"no {MINGW}")
SETUP = next(iter(sorted(glob.glob(os.path.join(BUILD, "SockCap-Setup-*.exe")))), None)
if not SETUP:                           skip(f"no SockCap-Setup-*.exe in {BUILD} (make installer CROSS=...)")

W = tempfile.mkdtemp(prefix="wine_installer_")
PFX = os.path.join(W, "prefix")
DRIVE = os.path.join(W, "installer_drive.exe")
b = subprocess.run([MINGW, "-O2", "-Wall", "-Wextra", "-o", DRIVE, os.path.join(HERE, "installer_drive.c")],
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

ENV = dict(os.environ, WINEPREFIX=PFX, WINEDEBUG="-all", DISPLAY=f":{disp}", WINEARCH="win64")
procs = []


def wine(*args, wait=True, timeout=120):
    if not wait:
        p = subprocess.Popen([WINE, *args], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(p)
        return p
    return subprocess.run([WINE, *args], env=ENV, capture_output=True, text=True, errors="replace", timeout=timeout)


def state():
    r = wine(DRIVE, "state", timeout=30)
    if "NO WINDOW" in r.stdout:
        return None
    m = re.search(r"edit=(.*) b1=(\d) b2=(\d) b3=(\d)", r.stdout)
    return (m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4))) if m else None


def click(i): wine(DRIVE, "click", str(i), timeout=30)


def wait_state(pred, what, secs=60):
    t = time.time()
    while time.time() - t < secs:
        s = state()
        if pred(s):
            return s
        time.sleep(0.5)
    ok(False, what, state())
    return None


def regval(key, name=None):
    r = wine("reg", "query", key, *(["/v", name] if name else []))
    return r.stdout if r.returncode == 0 else ""


def cleanup(code):
    for p in procs:
        if p.poll() is None: p.terminate()
    wine("wineboot", "-k", timeout=30)
    for ws in glob.glob("/usr/lib/wine/wineserver*") + glob.glob("/usr/lib/*/wine/wineserver*"):
        subprocess.run([ws, "-k"], env=ENV, capture_output=True)
        break
    xvfb.terminate()
    shutil.rmtree(W, ignore_errors=True)
    sys.exit(code)


try:
    wine("wineboot", "-i", timeout=300)                                        # create the prefix before anything else
    INST = r"C:\SockCapTest"
    HOST = os.path.join(PFX, "drive_c", "SockCapTest")

    wine(SETUP, wait=False)
    s = wait_state(lambda s: s is not None, "installer window appears (license page)")
    if s is None: cleanup(1)
    ok(s[1] == 1 and s[2] == 1 and s[3] == 0, "license page: Next and Cancel enabled, no Back", s)
    click(1)                                                                   # accept -> components
    s = wait_state(lambda s: s and s[3] == 1, "components page (Back is enabled)")
    ok(s is not None and s[0] == "-", "components page has no folder field", s)
    click(3)                                                                   # Back -> license
    s = wait_state(lambda s: s and s[3] == 0, "Back returns to the license page")
    click(1)
    wait_state(lambda s: s and s[3] == 1, "components page again")
    click(1)                                                                   # -> folder
    s = wait_state(lambda s: s and s[0] != "-", "folder page shows the install folder")
    ok(s is not None and "SockCap" in s[0], "default folder ends in SockCap", s)
    wine(DRIVE, "settext", "1019", INST)
    s = state()
    ok(s is not None and s[0] == INST, "typed folder is in the field", s)
    click(1)                                                                   # Install
    s = wait_state(lambda s: s and s[1] == 1 and s[2] == 0 and s[3] == 0, "install finishes (only Close is enabled)", 90)
    for f in ("sockcap_gui.exe", "sockcap.exe", "sc_forward.exe", "inject.dll", "sockcap.conf", "uninstall.exe"):
        ok(os.path.exists(os.path.join(HOST, f)), f"installed {f}")
    ok(INST in regval(r"HKLM\Software\SockCap"), "registry InstallDir is the typed folder")
    click(1)                                                                   # Close
    wait_state(lambda s: s is None, "installer window closes", 30)

    gui = wine(INST + r"\sockcap_gui.exe", wait=False)
    time.sleep(5)
    r = subprocess.run(["xwininfo", "-root", "-tree"], env=ENV, capture_output=True, text=True)
    ok("SockCap Control" in r.stdout, "installed sockcap_gui.exe shows the SockCap Control window")
    wine("taskkill", "/f", "/im", "sockcap_gui.exe", timeout=30)

    wine(INST + r"\uninstall.exe", wait=False)
    s = wait_state(lambda s: s is not None and s[1] == 1 and s[2] == 1, "uninstaller confirm page", 30)
    click(1)                                                                   # Uninstall
    wait_state(lambda s: s and s[1] == 1 and s[2] == 0, "uninstall finishes (only Close is enabled)", 60)
    click(1)
    wait_state(lambda s: s is None, "uninstaller window closes", 30)
    time.sleep(1)
    ok(not os.path.exists(os.path.join(HOST, "sockcap_gui.exe")), "uninstall removed the program files")
    ok(not os.path.exists(HOST), "uninstall removed the folder")
    ok(regval(r"HKLM\Software\SockCap") == "", "uninstall removed the registry key")
    ok(regval(r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "SOCKCAP_CONFIG") == "",
       "uninstall removed SOCKCAP_CONFIG")
except Exception as e:                                                         # a hung Wine call etc.: report, clean up
    ok(False, "check ran to the end", repr(e))

print("\nALL OK" if not fails else f"\n{len(fails)} FAILED: {fails}")
cleanup(1 if fails else 0)
