<h1><img src="crates/laplus/web/icon.png" width="36" height="36" align="absmiddle" alt=""> laplus</h1>

An approval gate between coding agents (Claude Code, Antigravity) and the 1Password CLI on
macOS — whether the agent runs **locally or on a remote Mac**. Each agent session must be approved **once per 1Password item** it
reads, and **every time** it writes. At your MacBook, approval is a Touch ID prompt
that names the host, session, item, reason and command. Away from the
Mac (screen locked, or idle 2 minutes) it is a push notification on your phone,
approved with Face ID in laplus's own Home Screen app (`laplus phone`), or
through another *away approver* you choose (such as
[psycommux](https://github.com/hongqn/psycommux)). Remote machines never need 1Password installed: their `op` shim forwards requests over a Unix socket to your MacBook for biometric approval.

![laplus demo: without laplus, an agent that needs a secret while you are away waits on a 1Password prompt nobody sees; with laplus the request comes to your phone; at the Mac, Touch ID once per item and session; writes ask every time](docs/demo/demo.svg)

<sub>Items and values are made up.
Regenerate with `python3 docs/demo/make_demo.py`.</sub>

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

The same model solves **remote coding agents**: if you run agents on a remote Mac
(e.g. a Mac Studio or build box), you don't have to sign in to 1Password there or
hand out broad service-account tokens. Drop the `laplus` shim (`op`) on the
remote machine and forward a Unix socket back to your MacBook — when a remote
agent needs a secret, Touch ID pops up on your MacBook (or Face ID on your phone)
while 1Password never leaves your personal machine.

## How it works

```
agent Bash call ── op (laplus via symlink) ──unix socket──> laplus serve (launchd)
                     │ not in an agent session,              │ peer pid → process chain
                     │ laplus down, or service account:      │ → nearest `claude` ancestor
                     └─> the real op, unchanged              │   = the session (pid + start time)
                                                             │ classify the command
                                                             │ ask (Touch ID) if needed
                                                             └─> the real op (Caskroom)
```

| Command | Approval |
|---|---|
| `op read`, `op item get`, `op document get` | once per (session, item); other fields of the same item are covered, and so is the item asked for with or without its vault (by ID) |
| `op run` (handled in the shim), `op inject` (handled in the daemon) | one prompt listing the items not yet approved; laplus resolves only those references itself |
| `op item/document create, edit, delete, move, share` | every time, never cached; `field=value` values are masked in the prompt |
| `op vault list`, `op item list`, `op whoami`, `--help` | none (names only), logged |
| anything else (`signin`, `account add`, `user`, `service-account`, references with `$VAR`, `op item get -`) | refused |

- A session is the nearest `claude` or `agy` process above the caller, by pid and start
  time (override with `LAPLUS_AGENT_NAMES`). Subagents and background tasks of one session share it; another
  session, a cron job or your own terminal never does. Grants end when that
  agent exits or after 12 h.
- An item is `(vault, item)` as written, lower-cased. `op item get X` (no
  vault) and `op://V/X/...` are different keys: an extra prompt, never a bypass.
- Set `LAPLUS_REASON="..."` on the command to show a reason in the prompt, on
  its own "Why: deploy" line under the items. Without one, it says "Why: no
  reason given". It is shown on one line, at most 80 characters.
- An agent that asks without a reason is told so on that call's stderr (in full once per
  session, then in one line): that `op` is laplus, how to set `LAPLUS_REASON`, and to run
  `laplus guide`, which says what laplus is, how to check it (the `op` symlink, `laplus status`,
  the audit log, this repository) and how to work with it (timeouts, denials, what asks and what
  does not). Agents learn to give reasons on their own.
- Every request is logged to `~/.laplus/audit.jsonl` (no values).
- laplus runs `op whoami` every 8 min while grants are live, so the app
  authorization does not idle out (10 min).

## Away from the Mac

What has to hold for agents to use 1Password while you are out:

- **1Password stays unlocked.** A locked 1Password can only be unlocked at the Mac; every `op` then
  waits and fails after `LAPLUS_OP_TIMEOUT` (20 s). Settings → Security: turn off "Lock when device
  locks or sleeps" and set a long idle lock. Unlock it before you leave.
- **laplus stays authorized.** It runs `op whoami` every 5 minutes so 1Password's CLI authorization
  (10 minutes idle) does not lapse. Its 12-hour cap still applies: authorize (one `op` call at the
  Mac) shortly before leaving.
- **The phone is paired.** See [The phone app](#the-phone-app). Check with `laplus doctor` and
  `laplus check-away`.
- **The away approver works.** `~/.local/laplus/bin/away-approver` (or `LAPLUS_AWAY_APPROVER`)
  gets the request as JSON on stdin and exits 0 to approve, 1 to decline; it is killed after the
  timeout, which must withdraw the request. Contract: `crates/laplus/src/away.rs`. `cargo xtask
  install` puts one there unless a file exists (delete it to take a newer one): laplus's phone app
  (`adapters/laplus-phone.sh`), or with `PSYCOMMUX=/path/to/psycommux` the psycommux adapter
  (`adapters/psycommux.sh`; psycommux running from a cmux terminal, with a `confirm` that takes
  `--headline`, `--item`, `--reason` and `--detail`).
  Approve in time: the whole approval of a request (Touch ID up to 60 s, then the phone) ends
  `LAPLUS_APPROVAL_BUDGET` (90 s) after it arrived, so with `op` (up to 20 s) the agent hears back
  before its 2-minute Bash timeout. A request approved after the agent gave up is not run.
- **Agents reach the shim.** `cargo xtask install` also points `/opt/homebrew/bin/op` at laplus, so
  sessions started before the PATH change go through it too. `brew upgrade 1password-cli` undoes
  that link (op then works without laplus); re-run install.
- The Mac does not sleep (power adapter, `sleep 0`, lid open).
- **A way back to the screen** for what only the Mac can do (unlock 1Password, authorize after the
  12-hour cap or a daemon restart): macOS Screen Sharing on, reached from the phone with a VNC
  client over Tailscale. In 1Password's dialog choose the password instead of Touch ID.

## The phone app

`laplus phone serve` is a second launch agent (`local.laplus.phone`), separate from the daemon:
the daemon, which holds 1Password's authorization, opens no network port. The phone service
listens on `127.0.0.1:8790` (`LAPLUS_PHONE_PORT`); HTTPS in front of it comes from Tailscale:

```sh
tailscale serve --bg --https=8789 http://127.0.0.1:8790   # once
laplus phone pair                                          # at the Mac
```

The app's address is this Mac's Tailscale name on port 8789 (or `LAPLUS_PHONE_URL`). `pair`
shows it as a QR code with a one-time code (10 minutes, 5 tries). On the phone: open it in
Safari, Share → Add to Home Screen, open laplus from the Home Screen, enter the code, set up Face
ID (a passkey for this Mac), and turn on notifications.

A request then arrives as a notification; the app shows what is asked, which items, the reason
and the session, with Approve and Decline. **Approve asks for Face ID every time**: it signs a
challenge made for that one request with the passkey, and the service checks the signature
(`laplus_core::phone`). A stolen cookie or an unlocked phone in someone else's hand can decline,
not approve. Push messages are encrypted end to end (RFC 8291) and hold the request's summary,
never a value.

- `laplus phone status`: address, paired phones, push subscriptions, open requests.
- `laplus phone reset`: forget every paired phone. Log: `~/.laplus/phone.log`; state:
  `~/.laplus/phone.json` (0600: VAPID key, passkeys' public keys, subscriptions, cookie hashes).

## Remote agents, local 1Password

Run coding agents on another Mac (e.g. a headless Mac Studio reached over Rex or SSH)
while **1Password and biometric approvals stay on your MacBook**. No 1Password app,
no `op` sign-in, and no service-account tokens are needed on the remote machine.

```
remote Mac (no 1Password)                          your MacBook (1Password + Touch ID)
agent ── op (shim) ── ~/.laplus/upstream.sock ──> ~/.laplus/remote.sock ──> laplus serve
         finds local claude/agy session   (Rex / SSH forward)   Touch ID / phone Face ID ──> real op
```

There, `op` is the same shim; it finds its `claude` or `agy` session locally and
sends the request, naming that session, through `~/.laplus/upstream.sock`: a forward
of this Mac's `~/.laplus/remote.sock`. The gate is unchanged: Touch ID here, the
phone when you are away. Prompts name the host (`macstudio · symphony · 42e457c0`),
and a remote session never shares grants with a local one.

- On the remote host there is no daemon and no 1Password; the shim never falls
  back to a local `op`. With the forward down, `op` there fails.
- `op` runs here, so a path in a remote command would name a file here: `--out-file`,
  `--in-file`, `--template` and `document create/edit` are refused from a remote
  host. `op inject -i/-o` and `op run --env-file` work: the shim reads and
  writes those files on its own host.
- This Mac has to be awake and online, with the forward up (any Unix socket forward
  works, e.g. Rex or `ssh -R ~/.laplus/upstream.sock:~/.laplus/remote.sock`).

```sh
cargo xtask install-remote studio   # shim on the Rex host `studio`, forward agent here
```

It installs `~/.local/laplus/bin/laplus` there with `op` links in that directory
and in `~/.local/bin`, and the launch agent `local.laplus.forward.studio` here
(`laplus forward …`, log `~/.laplus/forward-studio.log`).

## Limits

- macOS only. The daemon starts `op` through a private libsystem call
  (`responsibility_spawnattrs_setdisclaim`) so that macOS app data protection
  lets it reach the 1Password app; a macOS update could change that.
- Once a session is approved for an item, anything that session runs can read
  that item until the grant ends. Values handed out cannot be taken back.
- The check is done by laplus, a process of the same user. It guards against
  agents' mistakes and overreach, not against hostile code running as you.
- `op run` here does not mask secrets in the child's output.
- An agent can still call the real op by its full path
  (`/opt/homebrew/Caskroom/1password-cli/<version>/op`); it then just gets
  1Password's own prompt, as before laplus.
- 1Password locking (its auto-lock setting) revokes laplus's authorization;
  the next call shows 1Password's own prompt again.
- A remote session is the one its host's shim names. The daemon cannot check
  that claim, so anything running as you on the remote host can use that
  host's grants (until they expire; a remote session's end is not seen here).

## Install

Needs Rust (1.88+) and the Xcode command line tools.

```sh
cargo xtask install          # verify, build, install binary + op shim, (re)load the launch agent
echo 'export PATH="$HOME/.local/laplus/bin:$PATH"' >> ~/.zshrc
```

- One binary, `~/.local/laplus/bin/laplus`; `op` next to it is a symlink to it.
- Logs: `~/.laplus/laplus.log`; status: `laplus status`; everything end to end: `laplus doctor`.
- Drop all grants: `launchctl kickstart -k gui/$(id -u)/local.laplus`.
- Bypass for one command: `LAPLUS_DISABLE=1 op ...`.
- Uninstall: `launchctl bootout gui/$(id -u)/local.laplus; launchctl bootout gui/$(id -u)/local.laplus.phone; rm ~/Library/LaunchAgents/local.laplus{,.phone}.plist; rm -r ~/.local/laplus`, and remove the PATH line.
- Upgrading from the Python version: `cargo xtask install` replaces the shim and the launch agent; then `uv tool uninstall laplus`.

## Develop

`cargo xtask verify`: format check, clippy, and tests. The decision logic
(`crates/laplus-core`) is pure and tested against a fake host; end-to-end
tests run the real daemon and shim with a fake `op` and a fake approver.
Layout and invariants: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); working
rules for coding agents: [AGENTS.md](AGENTS.md).

## Next

- Check that the `op whoami` keepalive really keeps the app authorization alive.

## License

MIT. See [LICENSE](LICENSE).
