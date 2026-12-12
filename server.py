"""
Lifeline MCP Server - minimal, zero-dependency MCP server for rebooting a target MCP server.
Pure stdlib Python. No venv, no pip packages, no MCP SDK.
Runs on system Python for maximum isolation from the target server's failures.

Usage (MCP stdio):  python server.py
Usage (injection):  python server.py --inject [--kill]
"""

import ctypes
import ctypes.wintypes
import io
import json
import os
import re
import subprocess
import sys
import time

# ═══════════════════════════════════════════════════════════════════════════
#  CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

SYSTEM_PYTHON = sys.executable

# ---------------------------------------------------------------------------
#  CONFIGURATION - EDIT FOR YOUR SETUP
# ---------------------------------------------------------------------------
# lifeline watches ONE target MCP server that Claude Code launched. It finds
# that server's process by matching TARGET_MATCH against process command lines
# (constrained to the current Claude Code session's process tree). On reboot
# it brings the Claude Code window to the front, injects a "/mcp" reconnect so
# Claude relaunches the server, then checks that the old process was replaced
# by a new one.
#
#   TARGET_MATCH  Part of your server's launch command that identifies it,
#                 matched as whole path pieces: "server.py" matches
#                 ".../server.py" but not "embedding_server.py". If you run
#                 several Python MCP servers, narrow it to a folder or full
#                 path such as "my-mcp/server.py". lifeline never counts
#                 itself: it skips its own processes by pid and any process
#                 that runs this file by its absolute path.
#   TARGET_LABEL  How the server is named in status/log messages (cosmetic).
#   SHELL_CWD     Working directory for the fallback `shell` tool.
#
# Each can also be set via the matching LIFELINE_* environment variable.
TARGET_MATCH = os.environ.get("LIFELINE_TARGET_MATCH", "server.py")
TARGET_LABEL = os.environ.get("LIFELINE_TARGET_LABEL", "MCP server")
SHELL_CWD = os.environ.get("LIFELINE_SHELL_CWD", os.getcwd())

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "lifeline", "version": "2.0.1"}

# Injection timing (seconds) - tuned for Claude Code's Ink UI
DELAY_AFTER_MCP_CMD = 1.0
DELAY_AFTER_SELECT = 0.3
DELAY_AFTER_ARROW = 0.2
DELAY_AFTER_FOCUS = 0.3   # a freshly activated terminal can drop the first keys

# Reboot verification (seconds)
FOCUS_WAIT = 8.0          # reboot() waits this long for the injector's focus result
VERIFY_TIMEOUT = 25.0     # injector waits this long for new target pids after the keys
VERIFY_POLL = 1.0
ORPHAN_GRACE = 5.0        # old pids may linger this long next to new ones before kill_first kills them
NOTICE_DELAY = 5.0        # min. time between the Reconnect key and typing the notice

FOCUS_HINT = ("Claude Code window was probably not the active window: "
              "focus it and retry, or run /mcp")

# ═══════════════════════════════════════════════════════════════════════════
#  WIN32 CONSTANTS & STRUCTURES
# ═══════════════════════════════════════════════════════════════════════════

kernel32 = ctypes.windll.kernel32
user32 = ctypes.windll.user32

kernel32.CreateToolhelp32Snapshot.restype = ctypes.wintypes.HANDLE
kernel32.CreateFileW.restype = ctypes.wintypes.HANDLE
user32.GetForegroundWindow.restype = ctypes.wintypes.HWND
user32.SetForegroundWindow.argtypes = [ctypes.wintypes.HWND]
user32.SetForegroundWindow.restype = ctypes.wintypes.BOOL
user32.GetAncestor.argtypes = [ctypes.wintypes.HWND, ctypes.wintypes.UINT]
user32.GetAncestor.restype = ctypes.wintypes.HWND
kernel32.GetConsoleWindow.restype = ctypes.wintypes.HWND
_kernel32_le = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32_le.OpenProcess.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]
_kernel32_le.OpenProcess.restype = ctypes.wintypes.HANDLE
kernel32.WaitForSingleObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD]
kernel32.GetProcessTimes.argtypes = [ctypes.wintypes.HANDLE] + [ctypes.POINTER(ctypes.wintypes.FILETIME)] * 4
kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE = ctypes.c_void_p(-1).value
KEY_EVENT = 0x0001
GENERIC_RW = 0x80000000 | 0x40000000
FILE_SHARE_RW = 0x00000001 | 0x00000002
OPEN_EXISTING = 3
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
VK_RETURN = 0x0D
VK_DOWN = 0x28
VK_MENU = 0x12
GA_ROOTOWNER = 3
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
WAIT_TIMEOUT = 0x102
ERROR_INVALID_PARAMETER = 87
SW_RESTORE = 9
SPI_GETFOREGROUNDLOCKTIMEOUT = 0x2000
SPI_SETFOREGROUNDLOCKTIMEOUT = 0x2001
SPIF_SENDCHANGE = 0x0002


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.wintypes.DWORD),
        ("cntUsage", ctypes.wintypes.DWORD),
        ("th32ProcessID", ctypes.wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", ctypes.wintypes.DWORD),
        ("cntThreads", ctypes.wintypes.DWORD),
        ("th32ParentProcessID", ctypes.wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.wintypes.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class CHAR_UNION(ctypes.Union):
    _fields_ = [("UnicodeChar", ctypes.c_wchar), ("AsciiChar", ctypes.c_char)]


class KEY_EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("bKeyDown", ctypes.wintypes.BOOL),
        ("wRepeatCount", ctypes.wintypes.WORD),
        ("wVirtualKeyCode", ctypes.wintypes.WORD),
        ("wVirtualScanCode", ctypes.wintypes.WORD),
        ("uChar", CHAR_UNION),
        ("dwControlKeyState", ctypes.wintypes.DWORD),
    ]


class EVENT_UNION(ctypes.Union):
    _fields_ = [("KeyEvent", KEY_EVENT_RECORD), ("_pad", ctypes.c_byte * 16)]


class INPUT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventType", ctypes.wintypes.WORD),
        ("_pad0", ctypes.wintypes.WORD),
        ("Event", EVENT_UNION),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", ctypes.wintypes.WORD),
        ("wScan", ctypes.wintypes.WORD),
        ("dwFlags", ctypes.wintypes.DWORD),
        ("time", ctypes.wintypes.DWORD),
        ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("ki", KEYBDINPUT), ("_pad", ctypes.c_byte * 32)]


class INPUT_STRUCT(ctypes.Structure):
    _fields_ = [("type", ctypes.wintypes.DWORD), ("u", _INPUT_UNION)]


# ═══════════════════════════════════════════════════════════════════════════
#  PROCESS HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _snapshot_processes(name_filter):
    """Return list of {pid, name, parent_pid} for processes matching name_filter."""
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot is None or snapshot == INVALID_HANDLE:
        return []
    results = []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            while True:
                if name_filter.lower() in entry.szExeFile.lower():
                    results.append({
                        "pid": entry.th32ProcessID,
                        "name": entry.szExeFile,
                        "parent_pid": entry.th32ParentProcessID,
                    })
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snapshot)
    return results


def _get_cmdline(pid):
    """Get command line for a process via PowerShell Get-CimInstance."""
    try:
        out = subprocess.check_output(
            ['powershell', '-NoProfile', '-Command',
             f'(Get-CimInstance Win32_Process -Filter "ProcessId={pid}").CommandLine'],
            text=True, creationflags=subprocess.CREATE_NO_WINDOW, timeout=5
        )
        return out.strip()
    except Exception:
        pass
    return ""


def _batch_cmdlines(pids):
    """Get command lines for multiple PIDs in a single PowerShell call."""
    if not pids:
        return {}
    filter_expr = " or ".join(f"ProcessId={p}" for p in pids)
    try:
        out = subprocess.check_output(
            ['powershell', '-NoProfile', '-Command',
             f'Get-CimInstance Win32_Process -Filter "{filter_expr}" | '
             'ForEach-Object { "$($_.ProcessId)|$($_.CommandLine)" }'],
            text=True, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=10
        )
        result = {}
        for line in out.strip().splitlines():
            sep = line.find("|")
            if sep > 0:
                pid_str = line[:sep].strip()
                if pid_str.isdigit():
                    result[int(pid_str)] = line[sep+1:]
        return result
    except Exception:
        return {}


def _snapshot_all():
    """Return {pid: {pid, name, parent_pid}} for every running process."""
    all_procs = {}
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot is None or snapshot == INVALID_HANDLE:
        return {}
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            while True:
                all_procs[entry.th32ProcessID] = {
                    "pid": entry.th32ProcessID,
                    "name": entry.szExeFile,
                    "parent_pid": entry.th32ParentProcessID,
                }
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snapshot)
    return all_procs


def _ancestor_chain(pid, all_procs=None):
    """Walk up the process tree from pid, return list of {pid, name, parent_pid}."""
    if all_procs is None:
        all_procs = _snapshot_all()
    chain = []
    seen = set()
    while pid and pid not in seen and len(chain) < 20:
        seen.add(pid)
        info = all_procs.get(pid)
        if not info:
            break
        chain.append(info)
        pid = info["parent_pid"]
    return chain


def _walk_ancestors():
    """Walk up the process tree from our own PID."""
    return _ancestor_chain(os.getpid())


def find_claude_pid():
    """Find Claude Code's process by walking up from our own PID."""
    for ancestor in _walk_ancestors():
        if "claude" in ancestor["name"].lower():
            return ancestor["pid"]
    for proc in _snapshot_processes("claude.exe"):
        return proc["pid"]
    return None


def _session_pids(pids, claude_pid):
    """Filter pids down to those whose ancestor chain contains claude_pid."""
    if not pids or not claude_pid:
        return []
    all_procs = _snapshot_all()
    return [p for p in pids
            if any(a["pid"] == claude_pid for a in _ancestor_chain(p, all_procs))]


def _matches_target(cmd, match):
    """True if match appears in cmd as whole path pieces, so "server.py" never matches "embedding_server.py"."""
    cmd = cmd.replace("\\", "/")
    match = match.replace("\\", "/")
    if not match:
        return False
    edges = ' \t"\'/='
    start = cmd.find(match)
    while start != -1:
        end = start + len(match)
        starts_clean = start == 0 or match[0] in edges or cmd[start - 1] in edges
        ends_clean = end == len(cmd) or match[-1] in edges or cmd[end] in edges
        if starts_clean and ends_clean:
            return True
        start = cmd.find(match, start + 1)
    return False


# lifeline's own script (as given and with links resolved), normalized like the
# command lines it is compared with.
_LIFELINE_SCRIPTS = {p.replace("\\", "/").lower()
                     for p in (os.path.abspath(__file__), os.path.realpath(__file__))}
_LIFELINE_IDS = {}  # pid -> creation time of other lifeline processes known by pid


def _remember_lifeline(pid):
    """Never count pid as a target while it keeps its current creation time
    (the injector uses this for the lifeline server that started it)."""
    start = _proc_start(pid)
    if start is not None:
        _LIFELINE_IDS[pid] = start


def _is_lifeline(pid, cmd):
    """True for this process, a remembered lifeline pid, or a process running this file.
    A relative launch ("python server.py") leaves no path in the command line, so
    the pid checks are what keep this session's lifeline server out of the results.
    """
    if pid == os.getpid():
        return True
    start = _LIFELINE_IDS.get(pid)
    if start is not None and _proc_start(pid) == start:
        return True
    return any(_matches_target(cmd, script) for script in _LIFELINE_SCRIPTS)


def find_target_pids(session_claude_pid=None):
    """Find the target MCP server process(es). Returns list of PIDs.
    If session_claude_pid is given, only return instances spawned by that
    Claude process - other sessions' servers are left alone.
    """
    py_procs = _snapshot_processes("python")
    if not py_procs:
        return []
    cmdlines = _batch_cmdlines([p["pid"] for p in py_procs])
    match = TARGET_MATCH.lower()
    pids = []
    for proc in py_procs:
        cmd = cmdlines.get(proc["pid"], "").lower()
        if _matches_target(cmd, match) and not _is_lifeline(proc["pid"], cmd):
            pids.append(proc["pid"])
    if session_claude_pid is not None:
        pids = _session_pids(pids, session_claude_pid)
    return pids


def kill_pid(pid):
    try:
        result = subprocess.run(
            f"taskkill /PID {pid} /F", stdin=subprocess.DEVNULL, capture_output=True,
            text=True, creationflags=subprocess.CREATE_NO_WINDOW, timeout=5
        )
        return result.returncode == 0
    except Exception:
        return False


def _proc_start(pid):
    """Creation time of pid (FILETIME int), None if it is not running, -1 if it can't be queried."""
    h = _kernel32_le.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, pid)
    if not h:
        # Only "no such process" means gone; access denied must not read as a dead server.
        return None if ctypes.get_last_error() == ERROR_INVALID_PARAMETER else -1
    try:
        if kernel32.WaitForSingleObject(h, 0) != WAIT_TIMEOUT:
            return None
        times = [ctypes.wintypes.FILETIME() for _ in range(4)]
        if not kernel32.GetProcessTimes(h, *[ctypes.byref(t) for t in times]):
            return None
        return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
    finally:
        kernel32.CloseHandle(h)


def _process_ids(pids):
    """{str(pid): creation time} for the pids still running - pid + start time survives pid reuse."""
    ids = {}
    for p in pids:
        start = _proc_start(p)
        if start is not None:
            ids[str(p)] = start
    return ids


def _still_running(ids):
    return sorted(int(p) for p, start in ids.items() if _proc_start(int(p)) == start)


# ═══════════════════════════════════════════════════════════════════════════
#  KEYSTROKE INJECTION - METHOD 1: WriteConsoleInputW (no focus steal)
# ═══════════════════════════════════════════════════════════════════════════

def _make_key_records(char, vk=0):
    records = []
    for key_down in (True, False):
        rec = INPUT_RECORD()
        rec.EventType = KEY_EVENT
        rec.Event.KeyEvent.bKeyDown = key_down
        rec.Event.KeyEvent.wRepeatCount = 1
        rec.Event.KeyEvent.wVirtualKeyCode = vk
        rec.Event.KeyEvent.wVirtualScanCode = 0
        rec.Event.KeyEvent.uChar.UnicodeChar = char
        rec.Event.KeyEvent.dwControlKeyState = 0
        records.append(rec)
    return records


def inject_console(pid, keystrokes):
    """Inject keystrokes via AttachConsole + WriteConsoleInputW.
    keystrokes: list of (char, vk) tuples.
    """
    kernel32.FreeConsole()
    if not kernel32.AttachConsole(ctypes.wintypes.DWORD(pid)):
        return False
    try:
        handle = kernel32.CreateFileW(
            "CONIN$", GENERIC_RW, FILE_SHARE_RW, None, OPEN_EXISTING, 0, None
        )
        if handle is None or handle == INVALID_HANDLE:
            return False
        try:
            records = []
            for char, vk in keystrokes:
                records.extend(_make_key_records(char, vk))
            arr = (INPUT_RECORD * len(records))(*records)
            written = ctypes.wintypes.DWORD()
            kernel32.WriteConsoleInputW(handle, arr, len(records), ctypes.byref(written))
            return written.value > 0
        finally:
            kernel32.CloseHandle(handle)
    finally:
        kernel32.FreeConsole()


# ═══════════════════════════════════════════════════════════════════════════
#  KEYSTROKE INJECTION - METHOD 2: SendInput (focus steal fallback)
# ═══════════════════════════════════════════════════════════════════════════

def _window_title(hwnd):
    length = user32.GetWindowTextLengthW(hwnd)
    if length == 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 1)
    user32.GetWindowTextW(hwnd, buf, length + 1)
    return buf.value


_TERMINAL_HOSTS = {"windowsterminal.exe", "conhost.exe", "openconsole.exe",
                   "wezterm-gui.exe", "alacritty.exe"}
_GHOST_CLASSES = {"pseudoconsolewindow", "foregroundstaging"}


def _console_info(pid):
    """Read (console title, top-level window owning the console window) of pid via AttachConsole.
    Under ConPTY GetConsoleWindow is a hidden PseudoConsoleWindow owned by the
    hosting terminal's window; with classic conhost it is the window itself.
    Claude Code sets the title to the conversation title, which the terminal
    displays as its window title (fallback link when there is no owner).
    """
    kernel32.FreeConsole()
    if not kernel32.AttachConsole(ctypes.wintypes.DWORD(pid)):
        return "", 0
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = kernel32.GetConsoleTitleW(buf, 1024)
        con = kernel32.GetConsoleWindow()
        host = user32.GetAncestor(con, GA_ROOTOWNER) if con else 0
        return (buf.value if n else ""), (host or 0)
    finally:
        kernel32.FreeConsole()


def _title_core(title):
    """Strip spinner glyphs/decoration so titles match across animation frames."""
    return re.sub(r"^[\W_]+", "", title).strip()


def _window_class(hwnd):
    buf = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(hwnd, buf, 256)
    return buf.value


def _is_real_window(hwnd):
    """Filter out ConPTY ghost windows and other zero-size phantoms."""
    if not user32.IsWindowVisible(hwnd):
        return False
    if _window_class(hwnd).lower() in _GHOST_CLASSES:
        return False
    rect = ctypes.wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    return rect.right > rect.left and rect.bottom > rect.top


def _find_claude_window(target_pid):
    """Find the terminal window hosting the target Claude process.

    Tries, in order:
    0. Root owner of the target's console window (deterministic, also for
       delegated Windows Terminal, which is not in claude's process tree).
    1. Windows owned by claude's ancestor chain or their direct children
       (standalone conhost owns the console window as a child of the shell).
    2. Window whose title matches the target's console title (Windows
       Terminal as delegated default terminal is unrelated to claude in the
       process tree, but displays claude's console title - this also picks
       the right window when several WT windows run separate sessions).
    3. Windows owned by known terminal hosts, preferring claude in title.
    4. Any window with claude in the title (legacy behavior, last resort -
       can mis-hit e.g. an editor with CLAUDE.md open).
    """
    all_procs = _snapshot_all()
    chain = [a for a in _ancestor_chain(target_pid, all_procs)
             if a["name"].lower() != "explorer.exe"]
    chain_pids = []
    for ancestor in chain:
        chain_pids.append(ancestor["pid"])
        chain_pids.extend(p["pid"] for p in all_procs.values()
                          if p["parent_pid"] == ancestor["pid"])

    windows = []  # (owner_pid, hwnd) in z-order, topmost first

    @ctypes.WINFUNCTYPE(ctypes.wintypes.BOOL, ctypes.wintypes.HWND, ctypes.wintypes.LPARAM)
    def enum_proc(hwnd, _):
        pid = ctypes.wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        windows.append((pid.value, hwnd))
        return True

    user32.EnumWindows(enum_proc, 0)
    windows = [(p, h) for p, h in windows if _is_real_window(h)]

    # 0. Owner of the console window
    console_title, console_host = _console_info(target_pid)
    if console_host and any(h == console_host for _p, h in windows):
        return console_host

    # 1. Process-tree match (setups where the window owner is in the tree)
    for cpid in chain_pids:
        owned = [h for p, h in windows if p == cpid]
        # A process can own several windows; prefer one titled claude.
        for hwnd in owned:
            if "claude" in _window_title(hwnd).lower():
                return hwnd
        if owned:
            return owned[0]

    # 2. Console-title match (handles delegated Windows Terminal, including
    #    multiple WT windows hosting different Claude sessions)
    console_core = _title_core(console_title)
    if console_core:
        for _p, hwnd in windows:
            win_core = _title_core(_window_title(hwnd))
            if win_core and (win_core == console_core or console_core in win_core):
                return hwnd

    # 3. Known terminal hosts, preferring claude in title
    term_windows = [(p, h) for p, h in windows
                    if all_procs.get(p, {}).get("name", "").lower() in _TERMINAL_HOSTS]
    for _p, hwnd in term_windows:
        if "claude" in _window_title(hwnd).lower():
            return hwnd
    if len(term_windows) == 1:
        return term_windows[0][1]

    # 4. Title match anywhere (last resort)
    for _p, hwnd in windows:
        if "claude" in _window_title(hwnd).lower():
            return hwnd
    return 0


def _send_input_key(vk=0, char="", up=False):
    inp = INPUT_STRUCT()
    inp.type = INPUT_KEYBOARD
    flags = KEYEVENTF_KEYUP if up else 0
    if vk:
        inp.u.ki.wVk = vk
        inp.u.ki.dwFlags = flags
    else:
        inp.u.ki.wScan = ord(char)
        inp.u.ki.dwFlags = flags | KEYEVENTF_UNICODE
    inp.u.ki.time = 0
    inp.u.ki.dwExtraInfo = None
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT_STRUCT))


def _force_foreground(hwnd):
    """Bring hwnd to the foreground, defeating Windows' foreground lock.

    A bare SetForegroundWindow is refused unless the caller already owns the
    foreground. Workarounds: relax the lock timeout, restore the window if
    minimized, attach our input queue to the current foreground thread for
    the duration of the call and, if that is refused, retry after an Alt tap
    (the system lifts the foreground lock on Alt; the tap goes to the window
    that has focus at that moment, never to hwnd). Returns True only when
    GetForegroundWindow still reports hwnd after a short settle delay.
    """
    if user32.GetForegroundWindow() == hwnd:
        return True
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, SW_RESTORE)
    for alt_tap in (False, True):
        if _try_foreground(hwnd, alt_tap):
            time.sleep(DELAY_AFTER_FOCUS)
            if user32.GetForegroundWindow() == hwnd:
                return True
    return False


def _try_foreground(hwnd, alt_tap):
    if user32.GetForegroundWindow() == hwnd:
        return True  # never send the Alt tap to hwnd itself
    prev_timeout = ctypes.wintypes.DWORD()
    user32.SystemParametersInfoW(SPI_GETFOREGROUNDLOCKTIMEOUT, 0,
                                 ctypes.byref(prev_timeout), 0)
    user32.SystemParametersInfoW(SPI_SETFOREGROUNDLOCKTIMEOUT, 0,
                                 ctypes.c_void_p(0), SPIF_SENDCHANGE)

    fg = user32.GetForegroundWindow()
    fg_thread = user32.GetWindowThreadProcessId(fg, None) if fg else 0
    our_thread = kernel32.GetCurrentThreadId()
    attached = bool(fg_thread and fg_thread != our_thread
                    and user32.AttachThreadInput(our_thread, fg_thread, True))
    try:
        if alt_tap:
            _send_input_key(vk=VK_MENU)
            _send_input_key(vk=VK_MENU, up=True)
            time.sleep(0.05)
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
        user32.SetActiveWindow(hwnd)
    finally:
        if attached:
            user32.AttachThreadInput(our_thread, fg_thread, False)
        user32.SystemParametersInfoW(SPI_SETFOREGROUNDLOCKTIMEOUT, 0,
                                     ctypes.c_void_p(prev_timeout.value),
                                     SPIF_SENDCHANGE)

    for _ in range(25):  # poll up to ~0.5s for the switch to land
        if user32.GetForegroundWindow() == hwnd:
            return True
        time.sleep(0.02)
    return False


def inject_sendkeys(keystrokes, hwnd):
    """Inject via SendInput (requires the target window in foreground)."""
    if not hwnd:
        return False
    if not _force_foreground(hwnd):
        return False  # couldn't get focus; aborting beats typing into the wrong window
    for char, vk in keystrokes:
        if user32.GetForegroundWindow() != hwnd:
            return False  # focus moved away mid-sequence
        if vk:
            _send_input_key(vk=vk, up=False)
            time.sleep(0.02)
            _send_input_key(vk=vk, up=True)
        else:
            _send_input_key(char=char, up=False)
            time.sleep(0.02)
            _send_input_key(char=char, up=True)
        time.sleep(0.03)
    return True


def inject(keystrokes, hwnd):
    """Inject keystrokes via SendInput (WriteConsoleInputW silently fails with ConPTY)."""
    if inject_sendkeys(keystrokes, hwnd):
        return True, "sendkeys"
    return False, "SendInput failed (window lost or focus refused)"


# ═══════════════════════════════════════════════════════════════════════════
#  INJECTION MODE (--inject flag)
#  Spawned as a detached subprocess so timing delays don't block the server.
#  Sequence: focus window → /mcp → Enter → Enter → ↓ → Enter → verify that the
#  old target pids are gone and new ones exist → notice (on success only).
#  Progress and outcome go to reboot_state.json, read by reboot() and status().
# ═══════════════════════════════════════════════════════════════════════════

INJECT_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "inject.log")
REBOOT_STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reboot_state.json")


def _read_state():
    try:
        with open(REBOOT_STATE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _write_state(state):
    state["updated"] = time.strftime("%Y-%m-%d %H:%M:%S")
    tmp = f"{REBOOT_STATE}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1)
    for i in range(20):
        try:
            os.replace(tmp, REBOOT_STATE)
            return
        except PermissionError:  # a reader holds the file open for a moment
            if i == 19:
                os.remove(tmp)
                raise
            time.sleep(0.05)


def _injector_running(state):
    inj = state.get("injector") or {}
    return bool(inj.get("pid")) and _proc_start(inj["pid"]) == inj.get("start")


def _wait_for_replacement(claude_pid, old_ids, kill_first, timeout, log):
    """Poll until the old target pids are gone and new ones exist. Returns (new, surviving, killed)."""
    deadline = time.time() + timeout
    new_since = None
    killed = []
    while True:
        new = sorted(p for p in find_target_pids(claude_pid)
                     if old_ids.get(str(p)) != _proc_start(p))
        surviving = _still_running(old_ids)
        if new and not surviving:
            return new, surviving, killed
        if new and surviving:
            new_since = new_since or time.time()
            if kill_first and not killed and time.time() - new_since >= ORPHAN_GRACE:
                for dpid in surviving:
                    log(f"killed old {TARGET_LABEL} pid {dpid} (survived the reconnect)"
                        if kill_pid(dpid) else f"kill FAILED for old {TARGET_LABEL} pid {dpid}")
                killed = surviving
                time.sleep(0.5)
                continue
        if time.time() >= deadline:
            return new, surviving, killed
        time.sleep(VERIFY_POLL)


def _inject_args(argv):
    """run_injection() keyword arguments from an --inject command line."""
    def value(flag):
        idx = argv.index(flag) if flag in argv else -1
        return argv[idx + 1] if 0 <= idx < len(argv) - 1 else None

    def number(flag):
        v = value(flag)
        return int(v) if v and v.isdigit() else None

    return {"kill_first": "--kill" in argv, "kill_all": "--kill-all" in argv,
            "target_pid": number("--target"), "lifeline_pid": number("--lifeline-pid"),
            "attempt": value("--attempt")}


def run_injection(kill_first=False, target_pid=None, kill_all=False, attempt=None,
                  lifeline_pid=None):
    def log(m):
        line = f"[{time.strftime('%H:%M:%S')}] {m}\n"
        try:
            # FreeConsole (in _console_info) invalidates console-backed
            # stderr - a plain write here would kill the injector mid-sequence
            sys.stderr.write(line)
        except Exception:
            pass
        try:
            with open(INJECT_LOG, "a", encoding="utf-8") as f:
                f.write(line)
        except Exception:
            pass

    kill_first = kill_first or kill_all
    if lifeline_pid:
        _remember_lifeline(lifeline_pid)  # the server that started us is no target
    pid = target_pid or find_claude_pid()

    state = _read_state() if attempt else None
    if attempt and (state is None or state.get("attempt") != attempt):
        log(f"ERROR: no reboot state for attempt {attempt} (replaced by a newer attempt?) - aborting")
        sys.exit(1)
    if state is None:  # manual `--inject` run, not started by reboot()
        old = find_target_pids(pid) if pid else []
        state = {"attempt": time.strftime("%Y%m%d-%H%M%S") + "-cli",
                 "started": time.strftime("%Y-%m-%d %H:%M:%S"), "claude_pid": pid,
                 "old_pids": old, "old_ids": _process_ids(old),
                 "kill_first": kill_first, "kill_all": kill_all, "outcome": "pending"}
    state["injector"] = {"pid": os.getpid(), "start": _proc_start(os.getpid())}
    old_ids = state.get("old_ids", {})

    def update(**fields):
        state.update(fields)
        try:
            _write_state(state)
        except OSError as e:
            log(f"could not write {REBOOT_STATE}: {e}")

    def fail(error, hint):
        surviving = _still_running(old_ids)
        update(outcome="failed", error=error, hint=hint, surviving_pids=surviving)
        log(f"FAILED: {error} | surviving {TARGET_LABEL} pids: {surviving}")
        sys.exit(1)

    log(f"attempt {state['attempt']}: target claude pid: {pid}, "
        f"old {TARGET_LABEL} pids: {state.get('old_pids')}")
    try:
        if pid is None:
            fail("Claude Code process not found - nothing was sent", "run /mcp")
        update(stage="finding the Claude Code window")
        hwnd = _find_claude_window(pid)
        if not hwnd:
            fail("Claude Code window not found - nothing was sent or killed", "run /mcp")
        log(f"target window: {hwnd:#x} title={_title_core(_window_title(hwnd))!r}")

        # Focus before killing anything: no reconnect without focus.
        update(stage="bringing the Claude Code window to the front")
        was_in_front = user32.GetForegroundWindow() == hwnd
        if not _force_foreground(hwnd):
            fail("could not bring the Claude Code window to the foreground - "
                 "nothing was sent or killed", FOCUS_HINT)
        log("window in front" + ("" if was_in_front else " (switched)"))
        update(stage="sending the /mcp reconnect keys", focused=True, was_in_front=was_in_front)
        time.sleep(0.5)  # let reboot() return before the keys arrive, like before

        if kill_all:
            every = find_target_pids(None)
            mine = set(_session_pids(every, pid))
            others = [p for p in every if p not in mine]
            for dpid in others:
                log(f"killed {TARGET_LABEL} pid {dpid} (other session)" if kill_pid(dpid)
                    else f"kill FAILED for {TARGET_LABEL} pid {dpid} (other session)")
            update(killed_other_sessions=others)

        # Menu choreography for the current Claude Code /mcp UI:
        #   /mcp ⏎  (open server list)
        #   ⏎       (select the first-listed server = target)
        #   ↓       (move to the Reconnect action)
        #   ⏎       (fire Reconnect)
        # Only ever verified with the target still running, so it is not killed before this.
        # If the menu layout changes again, this is the block to update.
        stages = [
            ("/mcp + Enter", [(ch, 0) for ch in "/mcp"] + [("\r", VK_RETURN)], DELAY_AFTER_MCP_CMD),
            ("select server", [("\r", VK_RETURN)], DELAY_AFTER_SELECT),
            ("down arrow", [("\x00", VK_DOWN)], DELAY_AFTER_ARROW),
            ("reconnect", [("\r", VK_RETURN)], 0),
        ]
        for n, (label, keys, delay) in enumerate(stages, 1):
            ok, method = inject(keys, hwnd)
            if not ok:
                fail(f"stage {n} ({label}) not sent: {method}"
                     + ("; the /mcp menu may still be open" if n > 1 else ""), FOCUS_HINT)
            log(f"stage {n} ({label}): {method}")
            time.sleep(delay)
        keys_done = time.time()

        log("injection sequence complete - verifying")
        update(stage=f"verifying: waiting for the old {TARGET_LABEL} pids to go and new ones to start",
               keys_sent=True)
        new, surviving, killed = _wait_for_replacement(pid, old_ids, kill_first,
                                                       VERIFY_TIMEOUT, log)
        if killed:
            update(killed_pids=killed)
        if new and surviving:
            fail(f"new {TARGET_LABEL} pids {new} started, but old pids {surviving} are still "
                 f"running{' after the kill' if killed else ''}",
                 "kill the old pids or run /mcp")
        if surviving:
            why = ("the window was already in front - Claude Code may have been busy or the "
                   "/mcp menu differs from the key sequence, check the screen" if was_in_front
                   else "the keys went out right after a forced focus switch and may have "
                   "been dropped")
            fail(f"reconnect did not happen within {VERIFY_TIMEOUT:.0f}s: old {TARGET_LABEL} "
                 f"pids still running and no new ones ({why})", FOCUS_HINT)
        if not new:
            fail(f"old {TARGET_LABEL} processes are gone but no new ones started within "
                 f"{VERIFY_TIMEOUT:.0f}s", "run /mcp and check why the server does not start")

        update(outcome="success", stage="done", new_pids=new, surviving_pids=[])
        log(f"verified: old {TARGET_LABEL} pids {state.get('old_pids')} gone, new pids {new}")

        time.sleep(max(0.0, keys_done + NOTICE_DELAY - time.time()))
        old_txt = ", ".join(str(p) for p in state.get("old_pids") or []) or "none"
        status_msg = (f"[lifeline] {TARGET_LABEL} rebooted (verified): pids {old_txt} -> "
                      f"{', '.join(str(p) for p in new)}.")
        notify = [(ch, 0) for ch in status_msg] + [("\r", VK_RETURN)]
        ok, method = inject(notify, hwnd)
        update(notice_sent=ok)
        log(f"status prompt: {method}" if ok else f"status prompt FAILED: {method}")
    except SystemExit:
        raise
    except Exception as e:
        fail(f"injector crashed: {e!r}", "see inject.log, run /mcp")


# ═══════════════════════════════════════════════════════════════════════════
#  TOOL IMPLEMENTATIONS
# ═══════════════════════════════════════════════════════════════════════════

def tool_reboot(args):
    kill_first = args.get("kill_first", True)
    kill_all = args.get("kill_all", False)

    claude_pid = find_claude_pid()
    if claude_pid is None:
        return {"success": False, "status": "failed",
                "error": "Claude Code process not found - cannot inject keystrokes."}

    prev = _read_state()
    if prev and prev.get("outcome") == "pending" and _injector_running(prev):
        return {"success": False, "status": "failed",
                "error": f"reboot attempt {prev.get('attempt')} is still running - "
                         "wait for it and check status()"}

    old_pids = find_target_pids(claude_pid)
    attempt = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    state = {
        "attempt": attempt,
        "started": time.strftime("%Y-%m-%d %H:%M:%S"),
        "claude_pid": claude_pid,
        "old_pids": old_pids,
        "old_ids": _process_ids(old_pids),
        "kill_first": bool(kill_first or kill_all),
        "kill_all": bool(kill_all),
        "outcome": "pending",
        "stage": "starting the injector",
    }
    base = {
        "attempt": attempt,
        "claude_pid": claude_pid,
        "kill_scope": "all sessions" if kill_all else "this session only",
        "old_target_pids": old_pids,
    }

    inject_args = [SYSTEM_PYTHON, os.path.abspath(__file__), "--inject",
                   "--target", str(claude_pid), "--attempt", attempt,
                   "--lifeline-pid", str(os.getpid())]
    if kill_first:
        inject_args.append("--kill")
    if kill_all:
        inject_args.append("--kill-all")
    try:
        _write_state(state)
        proc = subprocess.Popen(
            inject_args,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except OSError as e:
        return {**base, "success": False, "status": "failed",
                "error": f"could not start the injector: {e}", "hint": "run /mcp"}

    deadline = time.time() + FOCUS_WAIT
    cur = state
    while time.time() < deadline:
        time.sleep(0.1)
        exited = proc.poll() is not None
        cur = _read_state() or cur
        if cur.get("attempt") != attempt:
            continue
        if cur.get("outcome") == "failed":
            return {**base, "success": False, "status": "failed", "error": cur.get("error"),
                    "hint": cur.get("hint"), "surviving_pids": cur.get("surviving_pids", [])}
        if cur.get("focused"):
            return {**base, "status": "pending",
                    "message": "The Claude Code window is in front and the /mcp reconnect keys "
                               "are being sent. NOT verified yet: the injector now waits up to "
                               f"{VERIFY_TIMEOUT:.0f}s for the old {TARGET_LABEL} pids to be gone and new "
                               f"ones to exist, and only then types '[lifeline] {TARGET_LABEL} rebooted "
                               "(verified): ...' into the prompt. On failure nothing is typed. "
                               "Confirm with status(): last_reboot.outcome must be 'success'."}
        if exited:
            error = (f"injector exited (code {proc.returncode}) without reporting - "
                     "see inject.log")
            state.update(outcome="failed", error=error, hint="run /mcp",
                         surviving_pids=_still_running(state["old_ids"]))
            try:
                _write_state(state)
            except OSError:
                pass
            return {**base, "success": False, "status": "failed", "error": error,
                    "hint": "run /mcp", "surviving_pids": state["surviving_pids"]}
    return {**base, "status": "pending",
            "message": f"The injector has not confirmed focus after {FOCUS_WAIT:.0f}s "
                       f"(stage: {cur.get('stage')}). Nothing is verified - check status()."}


def tool_status(_args):
    claude_pid = find_claude_pid()
    all_pids = find_target_pids()
    session_pids = _session_pids(all_pids, claude_pid)
    ancestors = [(a["pid"], a["name"]) for a in _walk_ancestors()]
    result = {
        "lifeline_pid": os.getpid(),
        "ancestors": ancestors,
        "claude_pid": claude_pid,
        "target_running": len(session_pids) > 0,
        "target_pids": session_pids,
        "other_session_target_pids": [p for p in all_pids if p not in session_pids],
    }
    last = _read_state()
    if last:
        old_ids = last.pop("old_ids", {})
        last["old_pids_still_running"] = _still_running(old_ids)
        last["this_session"] = last.get("claude_pid") == claude_pid
        if last.get("outcome") == "pending" and not _injector_running(last):
            last["note"] = "the injector is no longer running and recorded no outcome - see inject.log"
        last["injector"] = (last.get("injector") or {}).get("pid")
        result["last_reboot"] = last
    return result


def tool_shell(args):
    command = args.get("command", "")
    timeout = args.get("timeout", 30)
    if not command:
        return {"success": False, "error": "command is required"}
    try:
        result = subprocess.run(
            command, shell=True, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=timeout, cwd=SHELL_CWD,
        )
        return {
            "success": result.returncode == 0,
            "exit_code": result.returncode,
            "stdout": result.stdout[-4000:] if len(result.stdout) > 4000 else result.stdout,
            "stderr": result.stderr[-2000:] if len(result.stderr) > 2000 else result.stderr,
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": f"Command timed out after {timeout}s"}
    except Exception as e:
        return {"success": False, "error": str(e)}


def tool_read_file(args):
    path = args.get("path", "")
    if not path:
        return {"success": False, "error": "path is required"}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read(50_000)
        return {"success": True, "path": path, "content": content, "size": os.path.getsize(path)}
    except Exception as e:
        return {"success": False, "error": str(e)}


TOOL_DISPATCH = {
    "reboot": tool_reboot,
    "status": tool_status,
    "shell": tool_shell,
    "read_file": tool_read_file,
}

TOOL_DEFS = [
    {
        "name": "reboot",
        "description": ("Reconnect the target MCP server by typing /mcp into this Claude Code window. Use when the target's tools are failing or it has crashed. "
                        "The window is brought to the front first; if focus can't be confirmed nothing is typed and the result is status 'failed'. "
                        "Otherwise the result is status 'pending': a background injector sends the keys, then checks that the old target pids "
                        f"are gone and new ones exist, and only then types '[lifeline] {TARGET_LABEL} rebooted (verified): ...' into the prompt. "
                        "On failure nothing is typed - confirm with status() (last_reboot.outcome)."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "kill_first": {
                    "type": "boolean",
                    "description": "Kill this session's old target-server processes that are still alive after the reconnect started new ones (default: true). Nothing is killed before the reconnect.",
                },
                "kill_all": {
                    "type": "boolean",
                    "description": "Also kill every other Claude session's matching target-server instance before the reconnect; those sessions are not reconnected (default: false)",
                }
            },
        },
    },
    {
        "name": "status",
        "description": "Check whether the target MCP server and Claude Code are running, and show the last reboot attempt (outcome, error/hint, old and new target pids, old pids still running).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "shell",
        "description": "Execute a shell command. Fallback terminal for when the target server is down.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command to execute"},
                "timeout": {"type": "integer", "description": "Timeout in seconds (default: 30)"},
            },
            "required": ["command"],
        },
    },
    {
        "name": "read_file",
        "description": "Read a file. Fallback for when the target server's file tools are down.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute file path"},
            },
            "required": ["path"],
        },
    },
]


# ═══════════════════════════════════════════════════════════════════════════
#  MCP PROTOCOL (raw JSON-RPC 2.0 over stdio, no SDK)
# ═══════════════════════════════════════════════════════════════════════════

def jsonrpc_ok(id, result):
    return {"jsonrpc": "2.0", "id": id, "result": result}


def jsonrpc_err(id, code, message):
    return {"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}


def handle(msg):
    method = msg.get("method")
    id = msg.get("id")
    params = msg.get("params", {})

    if method == "initialize":
        return jsonrpc_ok(id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        })

    if method == "notifications/initialized":
        return None

    if method == "ping":
        return jsonrpc_ok(id, {})

    if method == "tools/list":
        return jsonrpc_ok(id, {"tools": TOOL_DEFS})

    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments", {})
        fn = TOOL_DISPATCH.get(name)
        if fn is None:
            return jsonrpc_err(id, -32601, f"Unknown tool: {name}")
        try:
            result = fn(args)
            return jsonrpc_ok(id, {
                "content": [{"type": "text", "text": json.dumps(result, indent=2)}],
            })
        except Exception as e:
            return jsonrpc_ok(id, {
                "content": [{"type": "text", "text": json.dumps({"error": str(e)})}],
                "isError": True,
            })

    if method and method.startswith("notifications/"):
        return None

    if id is not None:
        return jsonrpc_err(id, -32601, f"Method not found: {method}")

    return None


def serve():
    sin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8")
    sout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", write_through=True)

    while True:
        try:
            line = sin.readline()
        except (EOFError, OSError):
            break
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle(msg)
        if response is not None:
            sout.write(json.dumps(response) + "\n")
            sout.flush()


# ═══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    if "--inject" in sys.argv:
        run_injection(**_inject_args(sys.argv))
    else:
        serve()
