# 1Password CLI approval prompts when used by coding agents

Written 2026-10-17. Problem: every `op read` an agent makes seems to trigger a
biometric prompt, and the prompt does not say which secret is being read.

## How `op` authorization works (desktop-app integration)

Source: <https://www.1password.dev/cli/app-integration-security/>

- Authorization is per account and per **terminal window/tab** on macOS and
  Linux; sub-shells inherit it. A new window needs a new approval.
- Expires after **10 minutes of inactivity** (each use refreshes it), with a hard
  limit of **12 hours**. Locking the 1Password app revokes everything.
- The approval dialog shows only the account name and the requesting app (e.g.
  Terminal). It never shows which item or command. No setting changes this.
- `--session` / `OP_SESSION_*` only work when the app integration is **off**, so
  they are not a way to share an app-integration approval.
- `op daemon` and `--cache` cache data, not authorization.
- Every `op` call sends `NmRequestAuthorization` to the app (visible with
  `op read --debug`); the app alone decides whether to show the dialog.

## What was tested here (cmux terminal, Claude Code)

- Five consecutive Bash-tool calls (direct `op read` and via tmux) produced one
  prompt in total. Within one terminal and the 10-minute window, direct `op`
  does not prompt on every call.
- A per-agent-session tmux wrapper (`opx`, since deleted) worked but gained
  nothing over calling `op` directly, so it was dropped.
- Claude Code runs Bash calls without a TTY (`tty` prints `not a tty`), which
  suggested every call would count as a new session. That did not hold up.
- The user has seen repeated prompts in the past that were not explained by the
  10-minute idle expiry. Cause unknown (candidates: subagents, background
  tasks, sandbox on/off, several parallel terminals, app auto-lock on
  sleep/screen lock).

## Rejected options

- Dedicated agent vault + read-only Service Account: removes prompts but needs
  curating a vault, which the user does not want.
- `op signin --raw` session tokens: needs the integration off and leaves a
  token in the agent environment; weaker than biometrics.

## Current setup

`tools/system/op_audit_hook.py`, registered in `~/.claude/settings.json` as a
Pre/PostToolUse hook on `Bash`:

- Matches commands containing `op`/`opx` subcommands.
- On `pre`, sends a macOS notification (`terminal-notifier`) listing the
  `op://` references, so the biometric prompt can be matched to a command.
- Appends rows to `~/.agents/op-audit.jsonl`: timestamp, phase,
  `tool_use_id`, `session_id`, `agent_id`, background/no-sandbox flags, cmux
  surface, command text (no secret values).

Note: the global `defaultMode` is `bypassPermissions`, so Claude Code shows no
permission prompt for `op`; the 1Password dialog is the only gate, and the
notification is informational only (it cannot block the call).

## Next step: find the cause of repeated prompts

After a few days of use, pair `pre`/`post` rows by `tool_use_id`. Calls taking
several seconds were probably waiting on a human. Look for what the slow ones
have in common (subagent, background, sandbox, different cmux surface, gap
since the previous `op` call over 10 minutes).

```sh
jq -s 'group_by(.tool_use_id)[] | select(length==2)
       | {cmd: .[0].command, secs: (.[1].ts - .[0].ts), agent: .[0].agent_id,
          bg: .[0].background, surface: .[0].cmux_surface}' ~/.agents/op-audit.jsonl
```

## Update 2026-11-19: each Bash-tool call is a new authorization

Re-tested from a Claude Code session in cmux. Three `op vault list` calls in one
Bash-tool call took 6.5s, 1.1s, 1.1s (one approval). Two more Bash-tool calls
right after each took ~3.7s, and the user saw 2-3 prompts in total. So the
earlier "five calls, one prompt" result does not hold: every Bash-tool call
starts with no controlling terminal (`TTY ??`, session 0), and 1Password treats
each one as a new terminal session that needs its own approval.

The audit log agrees: of 98 real `op` calls (2026-10-17 to 2026-11-17, 22 cmux
surfaces), 94 took over 4s, including back-to-back calls on the same surface.

Implication: a single long-lived process that owns a terminal (e.g. a daemon in
a tmux pane) and runs `op` for every agent would need one approval per idle
window instead of one per call.

## Existing tools reviewed (2026-11-19)

- **YogevKr/opgate** (zsh, v0.6.2, 1 star): confirms the cause. Per its notes
  (op 2.35, 2026-09-11), the app keys an authorization to the *process session
  id* when there is no tty; `setsid` or redirecting stdin from a tty does not
  help. Its fix is a "holder": one long-lived process in its own session per
  agent session that runs `op` for callers, plus `op whoami` every 480s as a
  keepalive (12h cap). No phone approval.
- **kovyrin/agent-secret** (Go+Swift, signed/notarized, 22 stars, active):
  native macOS approval dialog showing reason, command and cwd; uses the
  1Password SDK desktop integration. Values only reach a child's environment
  (`agent-secret exec`), no raw reads, no writes. No phone approval.
- **localtaskrepo/opgate** (Go, created 2026-11-17, 3 commits, 0 stars): phone
  approval via passkey + Web Push, but the phone path reads through a
  read-only service account on a dedicated `Agents` vault, and needs an HTTPS
  name behind a reverse proxy. Good ideas: mandatory reason, kernel-read
  process chain in the request, "same again" grants, deny needs no auth.

Constraint for any away-from-Mac design that uses the desktop integration:
1Password here auto-locks after 60 min (`security.autolock.minutes`), and a
locked app revokes every authorization. Holding an authorization while away
needs a longer auto-lock and no lock on screen lock.
