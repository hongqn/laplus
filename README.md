# laplus

An approval gate between coding agents (Claude Code) and the 1Password CLI on
macOS. Each agent session must be approved **once per 1Password item** it
reads, and **every time** it writes. At the Mac, approval is a Touch ID prompt
that names the session, the item, the reason and the command. Away from the
Mac (screen locked) it will be the phone via psycommux (not built yet; until
then such requests are refused).

Background and measurements: [docs/background.md](docs/background.md).

The name: in *Mobile Suit Gundam Unicorn*, the La+ (Laplace) program holds the
way to Laplace's Box, the secret everyone is after, and discloses it one piece
at a time, only when its conditions are met, to the one pilot the Unicorn's
cockpit is biometrically registered to.

## Why

1Password ties a CLI authorization to the process session `op` runs in. Claude
Code runs every Bash call in a fresh session with no tty, so every `op` call
asked for Touch ID again, and the prompt never said what was being read.

laplus is one long-lived process (a launch agent), so 1Password authorizes it
once. It runs `op` for agents and makes the per-session, per-item decision
itself.

## How it works

```
agent Bash call ── op (shim, first on PATH) ──unix socket──> laplus (launchd)
                     │ not in an agent session,               │ peer pid → process chain
                     │ laplus down, or service account:          │ → nearest `claude` ancestor
                     └─> /opt/homebrew/bin/op unchanged       │   = the session (pid + start time)
                                                              │ classify the command
                                                              │ ask (Touch ID) if needed
                                                              └─> /opt/homebrew/bin/op
```

| Command | Approval |
|---|---|
| `op read`, `op item get`, `op document get` | once per (session, item); other fields of the same item are covered |
| `op run` (handled in the shim), `op inject` (handled in laplus) | one prompt listing the items not yet approved; laplus resolves only those references itself |
| `op item/document create, edit, delete, move, share` | every time, never cached; `field=value` values are masked in the prompt |
| `op vault list`, `op item list`, `op whoami`, `--help` | none (names only), logged |
| anything else (`signin`, `account add`, `user`, `service-account`, references with `$VAR`, `op item get -`) | refused |

- A session is the nearest `claude` process above the caller, by pid and start
  time. Subagents and background tasks of one session share it; another
  session, a cron job or your own terminal never does. Grants end when that
  `claude` exits or after 12 h.
- An item is `(vault, item)` as written, lower-cased. `op item get X` (no
  vault) and `op://V/X/...` are different keys: an extra prompt, never a bypass.
- Set `LAPLUS_REASON="..."` on the command to show a reason in the prompt.
- Every request is logged to `~/.laplus/audit.jsonl` (no values).
- laplus runs `op whoami` every 8 min while grants are live, so the app
  authorization does not idle out (10 min).

## Limits

- Once a session is approved for an item, anything that session runs can read
  that item until the grant ends. Values handed out cannot be taken back.
- The check is done by laplus, a process of the same user. It guards against
  agents' mistakes and overreach, not against hostile code running as you.
- `op run` here does not mask secrets in the child's output.
- An agent can still call `/opt/homebrew/bin/op` directly; it then just gets
  1Password's own prompt, as before laplus.
- 1Password locking (auto-lock, currently 60 min) revokes laplus's authorization;
  the next call shows 1Password's own prompt again.

## Install

```sh
./install.sh                 # tests, uv tool install, Touch ID helper, op shim, launch agent
echo 'export PATH="$HOME/.local/laplus/bin:$PATH"' >> ~/.zshrc
```

- Logs: `~/.laplus/laplus.log`; status: `laplus status`.
- Drop all grants: `launchctl kickstart -k gui/$(id -u)/local.laplus`.
- Bypass for one command: `LAPLUS_DISABLE=1 op ...`.
- Uninstall: `launchctl bootout gui/$(id -u)/local.laplus; rm ~/Library/LaunchAgents/local.laplus.plist; rm -r ~/.local/laplus; uv tool uninstall laplus`, and remove the PATH line.

## Develop

`uv run pytest` — policy unit tests, and end-to-end tests with the real daemon
and shim, a fake `op` and a fake approver (fake agent sessions are a tiny C
program named `fakeagent`).

## Next

- Phone approval when the screen is locked: a `psycommux approve` subcommand
  (approve/deny only), called by `TouchIDApprover` instead of refusing.
- Check that the `op whoami` keepalive really keeps the app authorization alive.
