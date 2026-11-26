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
# (constrained to the current Claude Code session's process tree), then on
# reboot it kills that process and injects a "/mcp" reconnect into the Claude
# Code terminal so Claude relaunches the server.
#
#   TARGET_MATCH  Part of your server's launch command that identifies it,
#                 matched as whole path pieces: "server.py" matches
#                 ".../server.py" but not "embedding_server.py". If you run
#                 several Python MCP servers, narrow it to a folder or full
#                 path such as "my-mcp/server.py".
#   TARGET_LABEL  How the server is named in status/log messages (cosmetic).
#   SHELL_CWD     Working directory for the fallback `shell` tool.
#
# Each can also be set via the matching LIFELINE_* environment variable.
TARGET_MATCH = os.environ.get("LIFELINE_TARGET_MATCH", "server.py")
TARGET_LABEL = os.environ.get("LIFELINE_TARGET_LABEL", "MCP server")
SHELL_CWD = os.environ.get("LIFELINE_SHELL_CWD", os.getcwd())

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "lifeline", "version": "1.0.0"}

# Injection timing (seconds) - tuned for Claude Code's Ink UI
DELAY_AFTER_MCP_CMD = 1.0
DELAY_AFTER_SELECT = 0.3
DELAY_AFTER_ARROW = 0.2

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
            text=True, creationflags=subprocess.CREATE_NO_WINDOW, timeout=10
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


def find_target_pids(session_claude_pid=None):
    """Find the target MCP server process(es). Returns list of PIDs.
    If session_claude_pid is given, only return instances spawned by that
    Claude process - other sessions' servers are left alone.
    """
    py_procs = _snapshot_processes("python")
    if not py_procs:
        return []
    cmdlines = _batch_cmdlines([p["pid"] for p in py_procs])
    self_pid = os.getpid()
    self_dir = os.path.basename(os.path.dirname(os.path.abspath(__file__))).lower()
    match = TARGET_MATCH.lower()
    pids = []
    for proc in py_procs:
        if proc["pid"] == self_pid:
            continue
        cmd = cmdlines.get(proc["pid"], "").lower()
        if self_dir and self_dir in cmd:  # skip lifeline itself and its --inject child
            continue
        if _matches_target(cmd, match):
            pids.append(proc["pid"])
    if session_claude_pid is not None:
        pids = _session_pids(pids, session_claude_pid)
    return pids


def kill_pid(pid):
    try:
        result = subprocess.run(
            f"taskkill /PID {pid} /F", capture_output=True, text=True,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=5
        )
        return result.returncode == 0
    except Exception:
        return False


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


def _console_title_of(pid):
    """Read the console title of the target process via AttachConsole.
    Claude Code sets it to the conversation title, and the hosting terminal
    displays it as the window title - a deterministic session -> window link.
    """
    kernel32.FreeConsole()
    if not kernel32.AttachConsole(ctypes.wintypes.DWORD(pid)):
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = kernel32.GetConsoleTitleW(buf, 1024)
        return buf.value if n else ""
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
    console_core = _title_core(_console_title_of(target_pid))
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
    foreground. The reliable workaround: relax the lock timeout, restore the
    window if minimized, and attach our input queue to the current foreground
    thread for the duration of the call. Returns True once hwnd is foreground.
    """
    if user32.GetForegroundWindow() == hwnd:
        return True
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, SW_RESTORE)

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
#  Sequence: /mcp → Enter → Enter → ↓ → Enter
# ═══════════════════════════════════════════════════════════════════════════

INJECT_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "inject.log")

def run_injection(kill_first=False, target_pid=None, kill_all=False):
    def log(m):
        line = f"[{time.strftime('%H:%M:%S')}] {m}\n"
        try:
            # FreeConsole (in _console_title_of) invalidates console-backed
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

    pid = target_pid or find_claude_pid()
    if pid is None:
        log("ERROR: Claude Code process not found")
        sys.exit(1)

    log(f"target claude pid: {pid}")

    # Resolve the window before killing anything - if we can't find it, we
    # can't reconnect, so leave the target alone.
    hwnd = _find_claude_window(pid)
    if not hwnd:
        log("ERROR: Claude window not found - aborting before killing anything")
        sys.exit(1)
    log(f"target window: {hwnd:#x} title={_title_core(_window_title(hwnd))!r}")

    if kill_first:
        scope = "all sessions" if kill_all else "this session"
        pids = find_target_pids(None if kill_all else pid)
        if not pids:
            log(f"no {TARGET_LABEL} processes to kill ({scope})")
        for dpid in pids:
            if kill_pid(dpid):
                log(f"killed {TARGET_LABEL} pid {dpid} ({scope})")
            else:
                log(f"kill returned nonzero for pid {dpid} (already dead?)")
        if pids:
            time.sleep(0.5)

    # Stage 1: type /mcp and press Enter
    stage1 = [(ch, 0) for ch in "/mcp"] + [("\r", VK_RETURN)]
    ok, method = inject(stage1, hwnd)
    log(f"stage 1 (/mcp + Enter): {method}" if ok else f"stage 1 FAILED: {method}")
    if not ok:
        sys.exit(1)
    time.sleep(DELAY_AFTER_MCP_CMD)

    # Menu choreography for the current Claude Code /mcp UI:
    #   /mcp ⏎  (open server list)
    #   ⏎       (select the first-listed server = target)
    #   ↓       (move to the Reconnect action)
    #   ⏎       (fire Reconnect)
    # This path is now uniform whether target is alive or freshly killed -
    # older builds let a 3rd Enter reconnect a dead server, that no longer
    # holds. If the menu layout changes again, this is the block to update.

    # Stage 2: Enter to select the (first-listed) target server
    ok, method = inject([("\r", VK_RETURN)], hwnd)
    log(f"stage 2 (select server): {method}" if ok else f"stage 2 FAILED: {method}")
    if not ok:
        sys.exit(1)
    time.sleep(DELAY_AFTER_SELECT)

    # Stage 3: Down arrow to the Reconnect action
    ok, method = inject([("\x00", VK_DOWN)], hwnd)
    log(f"stage 3 (down arrow): {method}" if ok else f"stage 3 FAILED: {method}")
    if not ok:
        sys.exit(1)
    time.sleep(DELAY_AFTER_ARROW)

    # Stage 4: Enter to fire Reconnect
    ok, method = inject([("\r", VK_RETURN)], hwnd)
    log(f"stage 4 (reconnect): {method}" if ok else f"stage 4 FAILED: {method}")

    log("injection sequence complete")

    # Wait for reconnect to settle, then send a status prompt
    time.sleep(5.0)
    status_msg = f"[lifeline] {TARGET_LABEL} rebooted."
    notify = [(ch, 0) for ch in status_msg] + [("\r", VK_RETURN)]
    ok, method = inject(notify, hwnd)
    log(f"status prompt: {method}" if ok else f"status prompt FAILED: {method}")


# ═══════════════════════════════════════════════════════════════════════════
#  TOOL IMPLEMENTATIONS
# ═══════════════════════════════════════════════════════════════════════════

def tool_reboot(args):
    kill_first = args.get("kill_first", True)
    kill_all = args.get("kill_all", False)

    claude_pid = find_claude_pid()
    if claude_pid is None:
        return {"success": False, "error": "Claude Code process not found - cannot inject keystrokes."}

    target_pids = find_target_pids(None if kill_all else claude_pid)

    inject_args = [SYSTEM_PYTHON, os.path.abspath(__file__), "--inject",
                    "--target", str(claude_pid)]
    if kill_first:
        inject_args.append("--kill")
    if kill_all:
        inject_args.append("--kill-all")

    subprocess.Popen(
        inject_args,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )

    return {
        "success": True,
        "message": f"Reboot sequence initiated. The {TARGET_LABEL} should reconnect in ~5 seconds.",
        "claude_pid": claude_pid,
        "kill_scope": "all sessions" if kill_all else "this session only",
        "target_pids_found": target_pids,
        "kill_requested": kill_first or kill_all,
    }


def tool_status(_args):
    claude_pid = find_claude_pid()
    all_pids = find_target_pids()
    session_pids = _session_pids(all_pids, claude_pid)
    ancestors = [(a["pid"], a["name"]) for a in _walk_ancestors()]
    return {
        "lifeline_pid": os.getpid(),
        "ancestors": ancestors,
        "claude_pid": claude_pid,
        "target_running": len(session_pids) > 0,
        "target_pids": session_pids,
        "other_session_target_pids": [p for p in all_pids if p not in session_pids],
    }


def tool_shell(args):
    command = args.get("command", "")
    timeout = args.get("timeout", 30)
    if not command:
        return {"success": False, "error": "command is required"}
    try:
        result = subprocess.run(
            command, shell=True, capture_output=True, text=True,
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
        "description": "Kill the target MCP server and trigger a Claude Code /mcp reconnect. Use when the target's tools are failing or it has crashed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kill_first": {
                    "type": "boolean",
                    "description": "Kill this session's target server process before reconnecting (default: true)",
                },
                "kill_all": {
                    "type": "boolean",
                    "description": "Kill every matching target-server instance on the machine, including other Claude sessions' (default: false)",
                }
            },
        },
    },
    {
        "name": "status",
        "description": "Check whether the target MCP server and Claude Code are running.",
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
        target = None
        if "--target" in sys.argv:
            idx = sys.argv.index("--target")
            if idx + 1 < len(sys.argv) and sys.argv[idx + 1].isdigit():
                target = int(sys.argv[idx + 1])
        run_injection(kill_first="--kill" in sys.argv, target_pid=target,
                      kill_all="--kill-all" in sys.argv)
    else:
        serve()
