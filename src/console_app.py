"""OpenCode Bypass - silent console that reports only real limit bypasses.

On start it quietly:
  - makes sure the background bypass workers are running (keeper + guard);
  - wires OpenCode to the local proxy (only if the proxy is alive);
  - closes an already open OpenCode, puts the "by Unkn0Wms1337" wordmark in place;
  - opens OpenCode again.

After that it stays quiet and prints one line only when a limit is actually bypassed
(a new address was obtained). Nothing else is printed. Errors are still shown.

Run with --worker keeper|guard to run a background worker (used internally).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from ouc_common import (
    DEST_DIR,
    GUARD_LOG_FILE,
    IS_LINUX,
    IS_WINDOWS,
    OPENCODE_LOG_FILE,
    SERVICE_PROXY_PORT,
    find_opencode_cli,
)

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0
DETACHED = getattr(subprocess, "DETACHED_PROCESS", 0) if IS_WINDOWS else 0

TITLE = "OpenCodeBypass by Unkn0Wms1337"

GUARD_LOG = GUARD_LOG_FILE
OPENCODE_LOG = OPENCODE_LOG_FILE
SERVICE_FILE = Path.home() / ".config" / "opencode" / "service.json"

PROXY_PORT = SERVICE_PROXY_PORT
PROXY_URL = f"http://127.0.0.1:{PROXY_PORT}"
PROXY_ARGS = f"--proxy-server={PROXY_URL} --proxy-bypass-list=127.0.0.1;localhost;::1;*.local"
PROXY_ENV_KEYS = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")
NO_PROXY_KEYS = ("NO_PROXY", "no_proxy")
NO_PROXY_VALUE = "127.0.0.1,localhost,::1"
WORKERS = (("keeper", "warp_keeper.py"), ("guard", "zen_guard.py"))

# "rotated #12: old -> new" (WARP), "Tor rotated #3: old -> new (msg)", "Custom proxy rotated #4: msg"
_ROTATED = re.compile(r"(?:^|\s)(?:Tor |Custom proxy )?rotated #(\d+):\s*(.*)$")
_STAMP = re.compile(r"^(\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$")

# The same phrases zen_guard looks for in OpenCode's log: they mean the free limit was just hit.
_WALL_PATTERNS = (
    "quotaexceeded",
    "quota exceeded",
    "quota_exceeded",
    "free usage limit",
    "free usage exceeded",
    "freeusagelimiterror",
    "rate limit exceeded",
    "rate_limit_exceeded",
    "429 too many requests",
    "free-tier usage limit",
    "too many requests",
    "exceeded your current quota",
    "usage limit reached",
    "credits exhausted",
    "status=429",
    "status: 429",
    "status 429",
    "code=429",
    "resource_exhausted",
    "ratelimit",
)
_last_detection = 0.0
_detection_lock = threading.Lock()
# A limit was detected: the guard now changes the address. The success line is printed only when
# the guard confirms that the new address really answers — at most once per detected limit.
_pending_bypass_until = 0.0
_pending_lock = threading.Lock()
BYPASS_WINDOW = 300.0
_tray = None
_IS_WIN = sys.platform == "win32"

# Read positions are kept here so a "resume" copy (started when the console is closed with X)
# can carry on exactly where the previous process stopped.
_guard_offset: int | None = None
_oc_offset: int | None = None
_resume = False
_startup_done = False
_target_exe: Path | None = None   # OpenCode process this run is looking after
_has_desktop = False              # true when the target is OpenCode Desktop (Electron), false for the CLI
_opencode_restarting = False      # true while this program itself closes/restarts OpenCode


def _wait_key(seconds: float = 30.0) -> None:
    """Wait for one key press at most `seconds`, never forever (the Windows console has no X button)."""
    if not (sys.stdin and sys.stdin.isatty()):
        return
    deadline = time.time() + seconds
    if IS_WINDOWS:
        try:
            import msvcrt
            while time.time() < deadline:
                if msvcrt.kbhit():
                    msvcrt.getwch()
                    return
                time.sleep(0.2)
        except Exception:
            pass
        return
    try:
        import select
        while time.time() < deadline:
            ready, _, _ = select.select([sys.stdin], [], [], 0.2)
            if ready:
                sys.stdin.read(1)
                return
    except Exception:
        pass


def _fatal(message: str) -> int:
    print(message, flush=True)
    # The window has no X button, so never wait forever: notice a key press, but leave on our own.
    _wait_key(30.0)
    try:
        if not _any_opencode_running():
            _wire_service_proxy(False)
            _stop_workers()
    except Exception:
        pass
    return 1


# ---------------------------------------------------------------------------------------------- console & tray
def _console_hwnd() -> int:
    if not _IS_WIN:
        return 0
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetConsoleWindow())
    except Exception:
        return 0


def _show_console() -> None:
    hwnd = _console_hwnd()
    if not hwnd:
        return
    try:
        import ctypes
        user32 = ctypes.windll.user32
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE: also brings back a minimized window
        user32.SetForegroundWindow(hwnd)
    except Exception:
        pass


def _keep_visible() -> None:
    """Never let the console stay minimized or hidden: restore it as soon as it disappears."""
    while True:
        try:
            hwnd = _console_hwnd()
            if hwnd:
                import ctypes
                user32 = ctypes.windll.user32
                if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
        except Exception:
            pass
        time.sleep(1.0)


def _hide_console() -> None:
    """Hide the console window (used only by the automatic safety fallbacks)."""
    hwnd = _console_hwnd()
    if not hwnd:
        return
    try:
        import ctypes
        ctypes.windll.user32.ShowWindow(hwnd, 0)  # SW_HIDE
    except Exception:
        pass


def _lock_window() -> None:
    """Take the close (X) and minimize items off the console's menu: the window stays open.

    Windows greys out the title-bar buttons for items removed from the system menu, so the
    console cannot be closed or minimized to the tray by accident. Re-applied every couple of
    seconds because the menu can be rebuilt (e.g. after the console properties dialog).
    """
    hwnd = _console_hwnd()
    if not hwnd:
        return
    try:
        import ctypes
        user32 = ctypes.windll.user32
    except Exception:
        return
    SC_SIZE, SC_MINIMIZE, SC_CLOSE = 0xF000, 0xF020, 0xF060
    while True:
        try:
            menu = user32.GetSystemMenu(hwnd, False)
            if menu:
                for item in (SC_CLOSE, SC_MINIMIZE, SC_SIZE):
                    user32.DeleteMenu(menu, item, 0)
        except Exception:
            return
        time.sleep(2.0)


# Cached handle to this process's console screen buffer (works also for a console created hidden).
_conout_handle = 0


def _conout() -> int:
    global _conout_handle
    if _conout_handle:
        return _conout_handle
    if not _IS_WIN:
        return 0
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateFileW.restype = ctypes.c_void_p
        handle = kernel32.CreateFileW("CONOUT$", 0xC0000000, 3, None, 3, 0, None)
        if handle and handle != ctypes.c_void_p(-1).value:
            _conout_handle = int(handle)
            return _conout_handle
    except Exception:
        pass
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetStdHandle(-11))
    except Exception:
        return 0


def _bind_console() -> None:
    """Point Python's streams at this process's own console (used by --resume).

    The resume copy is started with its stdout/stderr on NUL, so without this it would
    print into nothing and the console would stay blank when the user re-opens it.
    """
    if not _IS_WIN:
        return
    try:
        out = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
        sys.stdout = out
        sys.stderr = out
    except Exception:
        pass
    try:
        sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
    except Exception:
        pass


def _clear() -> None:
    if _IS_WIN:
        try:
            import ctypes
            from ctypes import wintypes

            class COORD(ctypes.Structure):
                _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

            class SMALL_RECT(ctypes.Structure):
                _fields_ = [("Left", ctypes.c_short), ("Top", ctypes.c_short),
                            ("Right", ctypes.c_short), ("Bottom", ctypes.c_short)]

            class CONSOLE_SCREEN_BUFFER_INFO(ctypes.Structure):
                _fields_ = [("dwSize", COORD), ("dwCursorPosition", COORD),
                            ("wAttributes", wintypes.WORD), ("srWindow", SMALL_RECT),
                            ("dwMaximumWindowSize", COORD)]

            kernel32 = ctypes.windll.kernel32
            handle = _conout()
            info = CONSOLE_SCREEN_BUFFER_INFO()
            if handle and kernel32.GetConsoleScreenBufferInfo(handle, ctypes.byref(info)):
                cells = info.dwSize.X * info.dwSize.Y
                written = wintypes.DWORD()
                origin = COORD(0, 0)
                kernel32.FillConsoleOutputCharacterW(handle, ord(" "), cells, origin, ctypes.byref(written))
                kernel32.FillConsoleOutputAttribute(handle, info.wAttributes, cells, origin,
                                                    ctypes.byref(written))
                kernel32.SetConsoleCursorPosition(handle, origin)
                return
        except Exception:
            pass
    if _IS_WIN:
        try:
            os.system("cls")
        except Exception:
            pass
        return
    try:
        sys.stdout.write("\x1b[H\x1b[2J\x1b[3J")
        sys.stdout.flush()
    except Exception:
        pass


def _asset(name: str) -> Path | None:
    bases = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bases.append(Path(sys._MEIPASS))  # type: ignore[attr-defined]
    bases.append(SRC_DIR)
    for base in bases:
        path = base / "assets" / name
        if path.is_file():
            return path
    return None


def _start_tray():
    """Tray icon with show/hide/exit. Returns the icon or None when unavailable."""
    global _tray
    if not _IS_WIN:
        return None
    try:
        import pystray
        from PIL import Image
    except Exception:
        return None
    path = _asset("opencodebypass.png") or _asset("opencodebypass.ico")
    if not path:
        return None
    try:
        image = Image.open(path)
    except Exception:
        return None

    def on_show(icon, item):
        _show_console()

    def on_quit(icon, item):
        try:
            icon.stop()
        finally:
            _shutdown(0)

    menu = pystray.Menu(
        pystray.MenuItem("Показать консоль", on_show, default=True),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Выход", on_quit),
    )
    try:
        icon = pystray.Icon("opencode-bypass", image, TITLE, menu)
        icon.run_detached()
        _tray = icon
        return icon
    except Exception:
        return None


def _stop_tray() -> None:
    global _tray
    icon, _tray = _tray, None
    if icon is None:
        return
    try:
        icon.stop()
    except Exception:
        pass


_close_handler = None

_screen_epoch = 0  # bumped whenever a screen takes over, cancels pending timers


_color_ok = False


def _enable_ansi() -> None:
    """Turn on VT escape sequences so green/red text works in the Windows console."""
    global _color_ok
    if not _IS_WIN:
        _color_ok = bool(getattr(sys.stdout, "isatty", lambda: False)())
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = _conout()
        mode = ctypes.c_uint32()
        if handle and kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            _color_ok = True
    except Exception:
        _color_ok = False


def _paint(text: str, code: str) -> str:
    if not _color_ok:
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def _green(text: str) -> str:
    return _paint(text, "92")


def _red(text: str) -> str:
    return _paint(text, "91")


def _cursor_visible(visible: bool) -> None:
    """Show/hide the console caret so it does not look like a stray underscore."""
    if not _IS_WIN:
        return
    try:
        import ctypes
        from ctypes import wintypes

        class CONSOLE_CURSOR_INFO(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("bVisible", wintypes.BOOL)]

        kernel32 = ctypes.windll.kernel32
        handle = _conout()
        info = CONSOLE_CURSOR_INFO()
        if handle and kernel32.GetConsoleCursorInfo(handle, ctypes.byref(info)):
            info.bVisible = bool(visible)
            kernel32.SetConsoleCursorInfo(handle, ctypes.byref(info))
    except Exception:
        pass


def _welcome() -> None:
    _clear()
    _enable_ansi()
    _cursor_visible(False)
    try:
        print("   " + _green("Welcome") + " to OpenCodeBypass" + _red(" by Unkn0Wms1337"), flush=True)
        tail = "\x1b[K" if _color_ok else "    "
        for dots in ("", ".", "..", "...", "..", "."):
            sys.stdout.write("\r   Loading" + dots + tail)
            sys.stdout.flush()
            time.sleep(0.30)
        sys.stdout.write("\r" + ("\x1b[K" if _color_ok else " " * 40 + "\r"))
        sys.stdout.flush()
        print("   " + _green("Successfully") + ".", flush=True)
        print("   You can start working.", flush=True)
    finally:
        _cursor_visible(True)


# ---------------------------------------------------------------------------------------------- workers
def _process_has(needle: str) -> bool:
    try:
        import psutil
    except Exception:
        return False
    for proc in psutil.process_iter(["cmdline"]):
        try:
            cmd = " ".join(proc.info.get("cmdline") or []).lower()
            if needle in cmd:
                return True
        except Exception:
            continue
    return False


def _worker_running(name: str) -> bool:
    script = dict(WORKERS)[name]
    return _process_has(script) or (_process_has("--worker") and _process_has(name))


def _pythonw() -> str:
    """Interpreter for the background workers: same one, without a console window where that exists."""
    exe = Path(sys.executable)
    if not getattr(sys, "frozen", False):
        if IS_WINDOWS:
            cand = exe.with_name("pythonw.exe")
            if cand.is_file():
                return str(cand)
        return str(exe)
    if IS_WINDOWS:
        return shutil.which("pythonw") or shutil.which("python") or ""
    return shutil.which("python3") or shutil.which("python") or sys.executable


def _start_worker(name: str, script: str) -> None:
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "--worker", name]
    else:
        cmd = [_pythonw(), str(SRC_DIR / "console_app.py"), "--worker", name]

    base = dict(cwd=str(SRC_DIR), close_fds=True,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not IS_WINDOWS:
        try:
            subprocess.Popen(cmd, start_new_session=True, **base)
        except Exception:
            pass
        return
    flags = NO_WINDOW | DETACHED
    # BREAKAWAY_FROM_JOB keeps the worker alive if Windows put this console into a job object.
    for extra in (0x01000000, 0):
        try:
            subprocess.Popen(cmd, creationflags=flags | extra, **base)
            return
        except Exception:
            continue


def _stop_workers() -> None:
    """Stop bypass workers left over from an older build so this build's code is used."""
    try:
        import psutil
    except Exception:
        return
    victims = []
    for proc in psutil.process_iter(["name", "cmdline"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if not name.startswith("python") and "opencodebypass" not in name:
                continue
            cmd = " ".join(proc.info.get("cmdline") or []).lower()
            if ("warp_keeper.py" in cmd or "zen_guard.py" in cmd
                    or ("--worker" in cmd and ("guard" in cmd or "keeper" in cmd))):
                if proc.pid != os.getpid():
                    victims.append(proc)
        except Exception:
            continue
    for proc in victims:
        try:
            proc.kill()
        except Exception:
            pass
    if victims:
        try:
            psutil.wait_procs(victims, timeout=5)
        except Exception:
            pass


def _remove_old_build() -> None:
    """Delete a leftover OpenCodeBypass.old.exe from a hot swap once its workers are gone."""
    try:
        old = Path(sys.executable).with_name("OpenCodeBypass.old.exe")
    except Exception:
        return
    for _ in range(20):
        try:
            if not old.is_file():
                return
            old.unlink()
            return
        except Exception:
            time.sleep(0.25)


def _ensure_workers() -> bool:
    _stop_workers()
    _remove_old_build()
    _start_worker("keeper", dict(WORKERS)["keeper"])
    _start_worker("guard", dict(WORKERS)["guard"])

    for _ in range(40):  # up to ~10 s for the proxy to come up
        if _port_open(PROXY_PORT):
            break
        time.sleep(0.25)

    for _ in range(20):
        if _worker_running("guard"):
            return True
        time.sleep(0.25)
    return _worker_running("guard")


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except Exception:
        return False


def _wire_service_proxy(enable: bool) -> None:
    try:
        cfg: dict = {}
        if SERVICE_FILE.is_file():
            try:
                cfg = json.loads(SERVICE_FILE.read_text(encoding="utf-8"))
            except Exception:
                cfg = {}
        if not isinstance(cfg.get("env"), dict):
            cfg["env"] = {}
        keys = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")
        if enable:
            for key in keys:
                cfg["env"][key] = PROXY_URL
            for key in ("NO_PROXY", "no_proxy"):
                cfg["env"][key] = "127.0.0.1,localhost,::1"
        else:
            for key in keys + ("NO_PROXY", "no_proxy"):
                cfg["env"].pop(key, None)
            if not cfg["env"]:
                cfg.pop("env", None)
        SERVICE_FILE.parent.mkdir(parents=True, exist_ok=True)
        SERVICE_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    except Exception:
        pass


# ---------------------------------------------------------------------------------------------- OpenCode
def _opencode_target() -> Path | None:
    """The OpenCode process this console looks after.

    Linux: OpenCode Desktop when installed (.deb/.rpm/AppImage), otherwise the real CLI.
    Windows: OpenCode Desktop's exe, exactly as before.
    """
    if not IS_WINDOWS:
        pinned = os.environ.get("OUC_REAL_BIN", "").strip()
        if pinned and Path(pinned).is_file():
            return Path(pinned)
        try:
            import desktop_brand
            folder = desktop_brand.desktop_dir()
        except Exception:
            folder = None
        if folder:
            for name in ("ai.opencode", "opencode-desktop", "OpenCode", "opencode-electron"):
                if (folder / name).is_file():
                    return folder / name
            return folder / "ai.opencode"
        found = find_opencode_cli()
        return Path(found) if found else None
    try:
        import desktop_brand
        folder = desktop_brand.desktop_dir()
    except Exception:
        folder = None
    return folder / "OpenCode.exe" if folder else None


def _is_desktop_target(exe: Path | None) -> bool:
    """True for OpenCode Desktop (Electron app.asar beside the exe), False for the plain CLI."""
    if exe is None:
        return False
    if IS_WINDOWS:
        return True
    return (exe.parent / "resources" / "app.asar").is_file()


def _desktop_processes(exe: Path) -> list:
    try:
        import psutil
    except Exception:
        return []
    target = str(exe).lower()
    parent = str(exe.parent).lower() + os.sep
    found = []
    for proc in psutil.process_iter(["name", "exe", "cmdline"]):
        try:
            info = proc.info
            path = (info.get("exe") or "").lower()
            if IS_WINDOWS:
                if (info.get("name") or "").lower() != "opencode.exe":
                    continue
                if path and path != target and not path.startswith(parent):
                    continue
            else:
                # The Linux CLI may be a launcher script, so the argv has to count too.
                cmdline = " ".join(info.get("cmdline") or []).lower()
                if not (path == target or target in cmdline):
                    continue
                if "opencodebypass" in cmdline:
                    continue
            found.append(proc)
        except Exception:
            continue
    return found


def _close_opencode(exe: Path) -> bool:
    procs = _desktop_processes(exe)
    if not procs:
        return True
    for proc in procs:
        try:
            if IS_WINDOWS:
                subprocess.run(["taskkill", "/PID", str(proc.pid)], capture_output=True, timeout=10,
                               creationflags=NO_WINDOW)
            else:
                os.kill(proc.pid, signal.SIGTERM)
        except Exception:
            pass
    import psutil
    _gone, alive = psutil.wait_procs(procs, timeout=8)
    for proc in alive:
        try:
            proc.kill()
        except Exception:
            pass
    if alive:
        psutil.wait_procs(alive, timeout=5)
    for _ in range(20):
        if not _desktop_processes(exe):
            return True
        time.sleep(0.25)
    return not _desktop_processes(exe)


def _apply_wordmark() -> None:
    try:
        import desktop_brand
        if not desktop_brand.desktop_running():
            desktop_brand._set_state(wordmark=True)
    except Exception:
        pass


def _ensure_context_guard() -> None:
    """Give OpenCode the provider's real context limits and install the trimmer.

    Without this, a custom provider keeps OpenCode's small default window, and a
    long prompt is rejected with the "maximum context length" error even though
    the provider would accept it. Best effort: a failure must never stop the app.
    """
    try:
        import context_guard
        context_guard.ensure()
    except Exception:
        pass


def _proxy_env(proxied: bool) -> dict:
    env = os.environ.copy()
    for key in PROXY_ENV_KEYS + NO_PROXY_KEYS:
        env.pop(key, None)
    if proxied:
        for key in PROXY_ENV_KEYS:
            env[key] = PROXY_URL
        for key in NO_PROXY_KEYS:
            env[key] = NO_PROXY_VALUE
    return env


def _launch_opencode(exe: Path, proxied: bool) -> None:
    """Start OpenCode fully detached from this console.

    A process started normally inherits this console and Windows kills everything attached
    to it when the console window is closed - so OpenCode would close together with the
    console. DETACHED_PROCESS gives it no console of ours at all. On Linux the console is a
    terminal, so the same idea is start_new_session=True and the proxy goes in the environment.
    """
    if not IS_WINDOWS:
        cmd = [str(exe)]
        if proxied and _is_desktop_target(exe):
            cmd += PROXY_ARGS.split()   # Electron ignores HTTPS_PROXY; Chromium switches work
        try:
            subprocess.Popen(cmd, cwd=str(exe.parent), env=_proxy_env(proxied),
                             start_new_session=True, close_fds=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
        return
    cmd = [str(exe)]
    if proxied:
        cmd += PROXY_ARGS.split()
    base = dict(cwd=str(exe.parent), close_fds=True,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    flags = DETACHED | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        subprocess.Popen(cmd, creationflags=flags, **base)
        return
    except Exception:
        pass
    try:  # last resort: still better than nothing
        subprocess.Popen(cmd, **base)
        return
    except Exception:
        pass
    if sys.platform == "win32" and hasattr(os, "startfile"):
        try:
            if proxied:
                os.startfile(str(exe), arguments=PROXY_ARGS)  # type: ignore[attr-defined]
            else:
                os.startfile(str(exe))  # type: ignore[attr-defined]
        except Exception:
            pass


# ---------------------------------------------------------------------------------------------- events
def _detection(stamp: str = "") -> None:
    """Clear the console and announce the moment the free limit is detected."""
    global _last_detection, _pending_bypass_until, _screen_epoch
    now = time.time()
    with _detection_lock:
        if now - _last_detection < 20:  # the same wall shows up in several log lines
            return
        _last_detection = now
    with _pending_lock:
        _pending_bypass_until = now + BYPASS_WINDOW
    _screen_epoch += 1  # cancel a pending return to the welcome screen
    _show_console()
    _clear()
    print(f"{stamp or time.strftime('%H:%M:%S')} Model limit {_green('detected')}.", flush=True)
    print("Free messages have ended.")
    print(f"Swapping ip. {_green('~12')}s")
    print()


def _confirmed(stamp: str) -> None:
    """Print the bypass line once, and only after the guard verified that the new address works."""
    global _pending_bypass_until, _screen_epoch
    now = time.time()
    with _pending_lock:
        if _pending_bypass_until <= now:
            return  # a rotation on its own (proactive hop, retry) is not a bypass
        _pending_bypass_until = 0.0
    _screen_epoch += 1
    _show_console()
    prefix = f"{stamp} " if stamp else ""
    print(f"{prefix}Limit bypass {_green('successfully')}", flush=True)
    print("Going to work!")
    print()
    # A few seconds later the console goes back to its resting welcome screen,
    # unless a new detection took the screen over in the meantime.
    epoch = _screen_epoch
    threading.Timer(5.0, lambda: _rest_screen(epoch)).start()


def _rest_screen(epoch: int | None = None) -> None:
    """The default resting screen of the console: the coloured welcome line."""
    global _screen_epoch
    if epoch is not None and epoch != _screen_epoch:
        return  # something newer is already on screen
    _screen_epoch += 1
    _show_console()
    _clear()
    _cursor_visible(False)
    try:
        print("   " + _green("Welcome") + " to OpenCodeBypass" + _red(" by Unkn0Wms1337"), flush=True)
        print("   You can start working.", flush=True)
    finally:
        _cursor_visible(True)


def _report(line: str) -> None:
    """React to one guard.log line: a detected limit, or a verified working address."""
    match = _STAMP.match(line)
    stamp, message = (match.group(1)[6:], match.group(2)) if match else ("", line)
    lowered = message.lower()
    if "wall detected" in lowered or "hit the free limit" in lowered:
        _detection(stamp)
        return
    # The guard checks the new address in its own hidden chat before touching the user's chats:
    # "it answered" (the check worked) or "'continue' arrived in chat" (the chat answered).
    if "it answered" in lowered or ("arrived in chat" in lowered and "continue" in lowered):
        _confirmed(stamp)


def _follow() -> None:
    """Tail guard.log from the end and report only bypasses; never replay old events."""
    global _guard_offset
    offset = _guard_offset or 0
    if not offset:
        try:
            offset = GUARD_LOG.stat().st_size
        except OSError:
            offset = 0

    while True:
        try:
            if not GUARD_LOG.is_file():
                time.sleep(1.0)
                offset = 0
                _guard_offset = 0
                continue
            size = GUARD_LOG.stat().st_size
            if size < offset:  # the log was rotated or truncated
                offset = 0
            if size > offset:
                with GUARD_LOG.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(offset)
                    chunk = fh.read()
                    offset = fh.tell()
                _guard_offset = offset
                for line in chunk.splitlines():
                    _report(line)
            time.sleep(1.0)
        except KeyboardInterrupt:
            return
        except Exception:
            time.sleep(2.0)


def _follow_opencode() -> None:
    """Tail OpenCode's own log and report the free limit the moment it appears."""
    global _oc_offset
    offset = _oc_offset or 0
    if not offset:
        try:
            offset = OPENCODE_LOG.stat().st_size
        except OSError:
            offset = 0

    while True:
        try:
            if not OPENCODE_LOG.is_file():
                time.sleep(2.0)
                offset = 0
                _oc_offset = 0
                continue
            size = OPENCODE_LOG.stat().st_size
            if size < offset:
                offset = 0
            if size > offset:
                with OPENCODE_LOG.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(offset)
                    chunk = fh.read(1024 * 1024)
                    offset = fh.tell()
                _oc_offset = offset
                if any(pattern in chunk.lower() for pattern in _WALL_PATTERNS):
                    _detection()
            time.sleep(1.0)
        except KeyboardInterrupt:
            return
        except Exception:
            time.sleep(2.0)


# ---------------------------------------------------------------------------------------------- resume
def _resume_startup() -> None:
    """Finish what the closed console was doing, then make sure OpenCode is running.

    Closing the window with X can land in the middle of the start-up sequence (OpenCode is
    killed, patched and started again). Without this the app would vanish and leave OpenCode
    closed. Now a hidden copy completes the sequence in the background.
    """
    global _startup_done, _target_exe
    time.sleep(2.0)
    exe = _opencode_target()
    if exe is None:
        _startup_done = True
        return
    _target_exe = exe

    if not _startup_done and not _has_desktop:
        _ensure_workers()
        _wire_service_proxy(_port_open(PROXY_PORT))
        _startup_done = True
        return

    if not _startup_done:
        if _close_opencode(exe):
            _ensure_workers()
            proxied = _port_open(PROXY_PORT)
            _wire_service_proxy(proxied)
            _apply_wordmark()
            if not _launch_opencode_verified(exe, proxied) and proxied:
                _wire_service_proxy(False)
                if not _launch_opencode_verified(exe, False):
                    try:
                        import desktop_brand
                        fixed, _ = desktop_brand.restore_all()
                    except Exception:
                        fixed = False
                    if not (fixed and _launch_opencode_verified(exe, False)):
                        print("OpenCode не запустился — запустите его вручную.", flush=True)
        _startup_done = True
        return

    # Start-up had finished: normally OpenCode is untouched. Only if it is gone
    # (e.g. it was still being restarted when the window closed) start it again.
    # The plain CLI belongs to the user's terminal: never start or kill it from here.
    if not _has_desktop:
        return
    if _desktop_processes(exe):
        time.sleep(3.0)
        if _desktop_processes(exe):
            return
    proxied = _port_open(PROXY_PORT)
    _wire_service_proxy(proxied)
    _launch_opencode(exe, proxied)


# ---------------------------------------------------------------------------------------------- main
def _worker_main(name: str) -> int:
    if name == "keeper":
        import warp_keeper
        return warp_keeper.main()
    if name == "guard":
        import zen_guard
        return zen_guard.main()
    return 2


def _set_title() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleTitleW(TITLE)
    except Exception:
        pass


def _launch_opencode_verified(exe: Path, proxied: bool) -> bool:
    """Start OpenCode and wait until its process is actually there."""
    _launch_opencode(exe, proxied)
    for _ in range(40):          # up to ~20 s
        if _desktop_processes(exe):
            return True
        time.sleep(0.5)
    return bool(_desktop_processes(exe))


def _is_main_process(proc) -> bool:
    """Electron helpers (renderer, GPU, utility, crashpad) carry --type=, the main app does not."""
    try:
        cmd = " ".join(proc.cmdline() or [])
    except Exception:
        cmd = ""
    return "--type=" not in cmd


def _opencode_main_processes(exe: Path) -> list:
    return [proc for proc in _desktop_processes(exe) if _is_main_process(proc)]


def _any_opencode_running() -> bool:
    target = _target_exe or _opencode_target()
    if target is None:
        return False
    for proc in _desktop_processes(Path(target)):
        try:
            if _is_main_process(proc):
                return True
        except Exception:
            continue
    return False


def _shutdown(code: int = 0) -> None:
    """Close down without ever leaving OpenCode without network.

    OpenCode is started through the local proxy (both --proxy-server and service.json env),
    so the proxy worker must stay alive while OpenCode runs. If OpenCode is gone, everything
    is stopped and the proxy settings are removed so the next OpenCode starts on the normal net.
    """
    if _any_opencode_running():
        _stop_tray()
        os._exit(code)
    _wire_service_proxy(False)
    _stop_workers()
    _stop_tray()
    os._exit(code)


def _watch_proxy(exe: Path) -> None:
    """Keep OpenCode online: if the local proxy dies, restart it; if it stays down, reload OpenCode."""
    while not _startup_done:
        time.sleep(0.5)
    time.sleep(20.0)          # OpenCode is still starting and the proxy is allowed to blip
    fails = 0
    while True:
        time.sleep(15.0)
        if _port_open(PROXY_PORT):
            fails = 0
            continue
        fails += 1
        if fails <= 3:
            _start_worker("keeper", dict(WORKERS)["keeper"])
            continue
        if not _has_desktop:
            # Restarting the CLI would throw away the user's terminal session; leave it alone.
            print("Локальный прокси остановился — перезапустите OpenCode, чтобы обход снова заработал.", flush=True)
            return
        _wire_service_proxy(False)
        print("Локальный прокси остановился — перезапускаю OpenCode без прокси.", flush=True)
        global _opencode_restarting
        try:
            if _desktop_processes(exe) and _opencode_proxied(exe):
                _opencode_restarting = True
                _close_opencode(exe)
                if not _launch_opencode_verified(exe, False):
                    print("OpenCode не запустился — запустите его вручную.", flush=True)
        except Exception:
            pass
        finally:
            _opencode_restarting = False
        return


def _opencode_proxied(exe: Path) -> bool:
    """True when the running OpenCode was started through our local proxy."""
    try:
        cfg = json.loads(SERVICE_FILE.read_text(encoding="utf-8"))
        env = cfg.get("env") or {}
        if isinstance(env, dict) and any(env.get(k) == PROXY_URL for k in PROXY_ENV_KEYS):
            return True
    except Exception:
        pass
    for proc in _desktop_processes(exe):
        try:
            cmdline = " ".join(proc.cmdline() or [])
            if f"--proxy-server={PROXY_URL}" in cmdline:
                return True
            proc_env = proc.environ()
            if any(proc_env.get(k) == PROXY_URL for k in PROXY_ENV_KEYS):
                return True
        except Exception:
            continue
    return False


def _watch_opencode_exit(exe: Path) -> None:
    """Exit the bypass console as soon as OpenCode itself is closed.

    Only the main OpenCode process counts: Electron's helper processes (renderer, GPU,
    crashpad) can linger for a few seconds and must not keep the console alive.
    """
    while not _startup_done:
        time.sleep(0.2)
    seen = False
    while True:
        if not _opencode_restarting:
            try:
                alive = bool(_opencode_main_processes(exe))
            except Exception:
                alive = True
            if alive:
                seen = True
            elif seen:
                print("OpenCode закрыт — программа завершается.", flush=True)
                _shutdown(0)
        time.sleep(0.3)


def _watch_loop(exe: Path | None = None) -> int:
    """Run the two log tailers: guard.log in this thread, OpenCode's log in another."""
    threading.Thread(target=_follow_opencode, daemon=True).start()
    # Only the Desktop app is "our" window: closing it ends the session. The CLI is a command the user
    # runs and finishes, so the console must stay up between runs instead of quitting when one returns.
    if exe is not None and _is_desktop_target(exe):
        threading.Thread(target=_watch_opencode_exit, args=(exe,), daemon=True).start()
    try:
        _follow()
    except KeyboardInterrupt:
        pass
    finally:
        _stop_tray()
    return 0


def _install_repair_entry() -> None:
    """At logon, drop proxy settings left behind by a crash/reboot when no proxy is running."""
    if getattr(sys, "frozen", False):
        cmd = f'"{sys.executable}" --fix-stale'
    else:
        py = _pythonw()
        if not py:
            return
        cmd = f'"{py}" "{SRC_DIR / "console_app.py"}" --fix-stale'

    if IS_WINDOWS:
        try:
            import winreg
        except Exception:
            return
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Run",
                                0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "OpenCodeBypassFix", 0, winreg.REG_SZ, cmd)
        except Exception:
            pass
        return

    # Linux: XDG autostart — same logical name and same --fix-stale flag.
    try:
        autostart = Path.home() / ".config" / "autostart"
        autostart.mkdir(parents=True, exist_ok=True)
        entry = autostart / "OpenCodeBypassFix.desktop"
        entry.write_text(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Version=1.0\n"
            "Name=OpenCodeBypassFix\n"
            "Comment=OpenCodeBypass stale-proxy repair\n"
            f"Exec={cmd}\n"
            "X-GNOME-Autostart-enabled=true\n"
            "Terminal=false\n",
            encoding="utf-8",
        )
    except Exception:
        pass


def _fix_stale_proxy() -> int:
    """If the local proxy isn't listening, make sure OpenCode isn't pointed at it."""
    if _port_open(PROXY_PORT):
        return 0
    _wire_service_proxy(False)
    # OpenCode may already be running with the dead proxy inherited at launch: reload it.
    exe = _opencode_target()
    if exe is None or not _is_desktop_target(exe):
        return 0
    try:
        if _opencode_main_processes(exe):
            _close_opencode(exe)
            _launch_opencode(exe, False)
    except Exception:
        pass
    return 0


def main() -> int:
    global _resume, _guard_offset, _oc_offset, _startup_done, _target_exe

    argv = sys.argv[1:]
    if argv[:1] == ["--fix-stale"]:
        return _fix_stale_proxy()
    if argv[:1] == ["--worker"]:
        return _worker_main(argv[1] if len(argv) > 1 else "")

    if argv[:1] == ["--resume"]:
        # Compatibility: the console is never hidden in the background any more, so this is
        # only accepted for old shortcuts; it behaves like a normal start without a window.
        _resume = True
        try:
            _guard_offset = int(argv[1]) or None
            _oc_offset = int(argv[2]) or None
        except (IndexError, ValueError):
            pass
        try:
            _startup_done = argv[3] == "1"
        except IndexError:
            _startup_done = False
        _bind_console()
        _set_title()
        _start_tray()
        _ensure_context_guard()
        threading.Thread(target=_resume_startup, daemon=True).start()
        exe = _opencode_target()
        globals()["_has_desktop"] = _is_desktop_target(exe)
        if exe is not None:
            _target_exe = exe
            threading.Thread(target=_watch_proxy, args=(exe,), daemon=True).start()
        return _watch_loop(exe)

    _set_title()
    _welcome()
    _start_tray()
    _install_repair_entry()
    if IS_WINDOWS:
        threading.Thread(target=_lock_window, daemon=True).start()
        threading.Thread(target=_keep_visible, daemon=True).start()

    try:
        exe = _opencode_target()
    except Exception as exc:
        return _fatal(f"Ошибка: {exc}")
    if exe is None:
        return _fatal("OpenCode не найден — установите OpenCode Desktop или opencode CLI.")
    _target_exe = exe
    _has_desktop = _is_desktop_target(exe)

    if not _has_desktop:
        # Plain CLI: it belongs to the user's terminal, so the bypass starts around it without touching it.
        workers_ok = _ensure_workers()
        proxied = _port_open(PROXY_PORT)
        _wire_service_proxy(proxied)
        if proxied:
            print(f"Прокси 127.0.0.1:{PROXY_PORT} включён для OpenCode — OpenCode уже можно запускать.", flush=True)
        else:
            print("Прокси не поднялся — OpenCode будет работать без обхода.", flush=True)
        if not workers_ok:
            print("Фоновый обход не запустился — OpenCode будет работать без обхода.", flush=True)
        _startup_done = True
        threading.Thread(target=_watch_proxy, args=(exe,), daemon=True).start()
        return _watch_loop(exe)

    # Close OpenCode first: the workers are restarted next and the proxy blips for a moment.
    if not _close_opencode(exe):
        return _fatal("OpenCode не закрылся. Закройте его вручную и запустите снова.")

    workers_ok = _ensure_workers()
    proxied = _port_open(PROXY_PORT)
    _wire_service_proxy(proxied)   # also clears stale proxy settings when it is down

    _apply_wordmark()
    _ensure_context_guard()

    started = _launch_opencode_verified(exe, proxied)
    if not started and proxied:
        # The proxy itself may be what keeps OpenCode from starting: open it without one.
        _wire_service_proxy(False)
        started = _launch_opencode_verified(exe, False)
        proxied = False
        if started:
            print("OpenCode открыт без прокси — обход в этот раз не подключился.", flush=True)
    if not started:
        # Last resort: an interrupted wordmark patch is the only thing we changed in OpenCode.
        try:
            import desktop_brand
            fixed, _ = desktop_brand.restore_all()
        except Exception:
            fixed = False
        if fixed:
            _wire_service_proxy(False)
            started = _launch_opencode_verified(exe, False)
            if started:
                print("OpenCode запущен без надписи by Unkn0Wms1337.", flush=True)
    if not started:
        return _fatal("OpenCode не запустился.")

    if not workers_ok:
        print("Фоновый обход не запустился — OpenCode будет работать без обхода.", flush=True)

    _startup_done = True
    threading.Thread(target=_watch_proxy, args=(exe,), daemon=True).start()
    return _watch_loop(exe)


if __name__ == "__main__":
    raise SystemExit(main())
