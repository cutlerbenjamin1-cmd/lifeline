# lifeline

A tiny watchdog MCP server for Claude Code on Windows.

When the MCP server Claude Code is working through crashes or hangs, its tools
stop responding and there is no tool left to call to fix it, so the session
stalls until someone steps in. lifeline is a second MCP server that removes that
dead end. It runs separately, on system Python, with zero dependencies, so it
stays up when the other one goes down. Claude can call its `reboot` tool to drive
Claude Code's `/mcp` reconnect, which replaces the stuck server; lifeline checks
that the old process really was replaced before it reports success. Claude then
picks the task back up on its own, with a fallback shell and file reader to use
in the meantime.

It is deliberately small and self-contained: one stdlib-only file, raw JSON-RPC
over stdio, no MCP SDK. There is almost nothing in it that can break.

## Requirements

- **Windows.** It uses Win32 (via ctypes) to enumerate processes and to inject
  keystrokes into the Claude Code terminal. It will not run on macOS or Linux
  as-is.
- **Claude Code.** The reboot flow drives Claude Code's `/mcp` menu.
- **Python 3.8+** on PATH. No pip packages.

## Tools

- `reboot` - reconnect the target MCP server through Claude Code's `/mcp` menu,
  which relaunches it. Use when the target's tools are failing. It answers
  `pending` or `failed` and never claims success itself; see Reading the result.
- `status` - report whether the target server and Claude Code are running, with
  PIDs and the process ancestry lifeline is using, plus `last_reboot`: the
  outcome of the most recent reboot attempt.
- `shell` - run a shell command. A fallback terminal for when the target is down.
- `read_file` - read a file. A fallback for when the target's file tools are down.

## How reboot works

1. Find the Claude Code process by walking up lifeline's own process tree.
2. Find the target server process by matching `TARGET_MATCH` against process
   command lines, limited to the current Claude Code session's process tree so it
   never touches another session's server. Its PID and creation time are
   recorded, so a reused PID is never mistaken for the old server.
3. Start a background injector and wait up to `FOCUS_WAIT` (8 s) for it to
   report whether it got the Claude Code window in front.
4. The injector finds the terminal window hosting Claude Code and brings it to
   the front. Focus only counts once Windows still reports that window as the
   foreground window after a short settle delay. If focus can't be confirmed,
   the injector aborts: nothing is typed, nothing is killed, and `reboot`
   returns `failed` with a hint to focus the window and retry, or to run `/mcp`
   by hand.
5. Inject keystrokes into the Claude Code terminal: `/mcp` then Enter to open the
   server menu, Enter to select the server, Down to the Reconnect action, Enter
   to fire it. The window is brought to the front again before each stage and
   focus is checked before every key; if focus is lost mid-stage, typing stops
   and the attempt fails. Claude Code reconnects, which relaunches the server.
6. Verify: wait up to `VERIFY_TIMEOUT` (25 s) for the old server process to be
   gone and a new one to exist. With `kill_first` (the default), old processes
   still running `ORPHAN_GRACE` (5 s) after the new ones appeared are killed.
   Nothing is killed before the reconnect: the menu sequence has only been
   verified while the server is still running.
7. Only if that check passes, type
   `[lifeline] <TARGET_LABEL> rebooted (verified): pids <old> -> <new>.` into the
   Claude Code prompt and submit it, so Claude learns the server is back. After
   any failure nothing is typed.

`kill_all=true` also kills every other Claude Code session's matching server,
after focus is confirmed and before the keys go out. Those sessions are not
reconnected.

Step 5 is the fragile part. See Adapting below.

## Reading the result

`reboot` returns one of:

- `status: "pending"` - the window is in front and the keys are going out, but
  nothing is verified yet. Wait for the `[lifeline] ... rebooted (verified)`
  line, or call `status` and check `last_reboot.outcome`.
- `status: "failed"`, `success: false` - with `error` and, where known, `hint`
  and `surviving_pids` (old server processes still running). Nothing is typed
  after a failure.

`status` reports the latest attempt as `last_reboot`: `outcome` (`pending`,
`success` or `failed`), `stage`, `error`, `hint`, `old_pids`, `new_pids`,
`surviving_pids`, `old_pids_still_running` (checked live), `was_in_front` and
`this_session`. A second `reboot` is refused while an injector is still running.

Call `reboot` as the last action of a turn and let the verified notice start the
next one. A reboot while Claude keeps working in the same turn is untested.

## Install

lifeline is one file. Point Claude Code at it and run it with your **system**
Python, not the target server's virtualenv. That is the whole point: it should
survive if the target's environment is what broke. `example_config.json` shows
the shape:

```json
{
  "mcpServers": {
    "lifeline": {
      "command": "python",
      "args": ["C:/path/to/lifeline/server.py"],
      "env": {
        "LIFELINE_TARGET_MATCH": "my-mcp/server.py",
        "LIFELINE_TARGET_LABEL": "my-mcp"
      }
    }
  }
}
```

## Adapting it to your setup

Everything you need to change is the CONFIG block at the top of `server.py`, or
the matching `LIFELINE_*` environment variables:

- `TARGET_MATCH` - part of your server's launch command that identifies it,
  matched as whole path pieces: `server.py` matches `.../server.py` but not
  `embedding_server.py`. It works as-is if your MCP server is the only Python
  `server.py` you launch; if you run several, narrow it (for example
  `my-mcp/server.py`, or a distinctive folder name). Matching is already limited
  to your Claude Code session's process tree, except for `kill_all`. lifeline
  never counts itself, although it is a `server.py` too: it skips its own
  processes by pid and any process that runs its file by the absolute path.
  Give that absolute path in the config, as above, so other sessions' lifeline
  instances are recognised as well; with a relative path only this session's
  are, which matters for `kill_all`.
- `TARGET_LABEL` - cosmetic name used in status and log messages.
- `SHELL_CWD` - working directory for the `shell` tool.

**The `/mcp` menu choreography is the part most likely to need tweaking.** The
injection in `run_injection()` assumes the target is the FIRST server listed in
Claude Code's `/mcp` menu and that Reconnect is one Down from the top (Enter,
Down, Enter). If you have several MCP servers, a different menu order, or a
Claude Code build whose menu differs, adjust that stage sequence, and the
`DELAY_*` timing constants if injection is racing the UI. `FOCUS_WAIT`,
`VERIFY_TIMEOUT`, `ORPHAN_GRACE` and `NOTICE_DELAY` set how long `reboot` waits
for the focus result, how long the injector waits for the new server process,
how long an old process may linger before `kill_first` kills it, and the minimum
gap before the notice is typed. lifeline writes `inject.log` and
`reboot_state.json` next to `server.py`, recording each stage and the outcome,
which makes tuning quick.

## Safety

This is a recovery tool, so it is intentionally powerful and unsandboxed: `shell`
runs arbitrary commands, `read_file` reads any path, and `reboot` kills processes,
brings the Claude Code window to the front and types into it. To get past
Windows' focus lock it may send a single Alt key tap, which goes to whichever
window has focus at that moment. Only ever run it locally, as your own MCP
server. Do not expose it over a network.

## License

MIT. See LICENSE.
