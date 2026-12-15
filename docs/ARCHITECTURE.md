# Architecture

## Bird's-eye view

```
agent Bash call ── op (laplus binary, via symlink first on PATH) ──unix socket──> laplus serve (launchd)
                     │ not in an agent session, daemon down,                        │ peer pid (kernel) → process chain
                     │ LAPLUS_DISABLE or a service account:                         │ → nearest `claude` = the session
                     └─> real op, unchanged                                         │ Gate: classify, ask, grant, run
                                                                                    └─> real op
```

One process (the daemon) holds 1Password's CLI authorization, so 1Password asks once; laplus makes the
per-session, per-item decisions itself. The shim and the daemon are the same binary.

Agents on another host reach the same daemon through a second socket, `remote.sock`, forwarded there
by Rex as `upstream.sock`. The shim on that host finds its session itself and sends it as the request's
`origin`; the daemon builds a `Session` with that host's name.

## Code map

The workspace has a functional core and an imperative shell, as two crates. The crate boundary enforces
it: the core cannot reach the OS.

### `crates/laplus-core` (decisions, no IO)

- `policy`: `classify(argv) -> Decision` with `Kind` meta / read / inject / write / deny, the item keys
  touched, and a secret-free label. Unknown or ambiguous means deny.
- `refs`: `ref_item` (op:// reference → `ItemKey`, refusing `$` and control characters), template
  scanning and one-pass rendering for `op inject`.
- `gate`: `Gate<H: Host>` runs a request end to end: classify, check grants, ask through `Host::ask`
  (one prompt at a time), record grants, run `op` through `Host::run_op`, render templates, audit.
  `Host` is the only door to the outside world (clock, prompt, process info, item titles, files, audit).
  Prompts name items as `vault › title › field`: an item asked for by ID is looked up with
  `op item list` (metadata only, no values) before asking.
- `wire`: `Request` / `Response`, one JSON object per line, bytes in base64. `Origin` is a remote
  caller's session; `Origin::checked` vets what of it reaches prompts.

### `crates/laplus` (macOS shell)

- `main.rs`: invoked as `op`, it is the shim; otherwise `serve`, `status`, or the internal `touchid`.
- `shim`: decides between the real op, the local daemon and the Mac's daemon through `upstream.sock`
  (handling `op inject` files on its own host there); runs `op run` itself (asks the daemon to resolve
  references, then execs the command with values in its environment).
- `daemon`: binds the local and the remote socket (0600 in a 0700 dir), one thread per connection,
  finds the session from `LOCAL_PEERPID` (local) or the checked `origin` (remote), calls `Gate::handle`; a keepalive thread prunes dead sessions and runs `op whoami` every 5 min, always, so 1Password's
  authorization of the daemon does not idle out while the owner is away.
- `host`: `SystemHost`, the real `Host`. It starts op as `laplus exec-op <op> <args>`, which replaces
  itself with op while disclaiming responsibility: macOS checks access to 1Password's group container
  (how op finds the desktop app) against the responsible process, and refuses the ad-hoc signed laplus
  that launchd started ("no account found"). `owner_approver` asks through the away approver (`away`) when
  the owner is away (screen locked or idle 2 min), otherwise runs `laplus touchid <text>` as a child
  with a timeout and falls back to the away approver if nobody answers.
- `away`: runs the owner's away approver (a program; JSON on stdin, exit 0 approves, killed at the
  timeout). The daemon knows no phone channel; `adapters/laplus-phone.sh` (laplus's own) and
  `adapters/psycommux.sh` are two.
- `phone/`: `laplus phone`, a separate process and launch agent. `server` serves the Home Screen
  app (`crates/laplus/web/`) on 127.0.0.1 behind `tailscale serve`, and `phone.sock` for `laplus
  phone ask|pair|status|reset`; `push` encrypts Web Push (RFC 8291/8292) and posts it with curl;
  `store` keeps `phone.json`. Whether a pairing code or a passkey approval is good is decided in
  `laplus_core::phone`.
- `macos/`: all `unsafe` code. `procs` reads the process tree with `proc_pidinfo` and `KERN_PROCARGS2`
  (matching the executable path as started, e.g. `~/.local/bin/claude`, not the resolved versioned
  file); `touchid` calls LocalAuthentication; `mod.rs` has the peer pid, `setsid`, the screen lock and idle
  checks, and `exec_disclaimed`.

## Invariants

- A session is (pid, start time) of the nearest agent process at or above the caller. Grants are per
  session and per `ItemKey`, last `LAPLUS_GRANT_TTL`, and die with the session (pruned by the keepalive).
  A grant without a vault (`op://*/X`) covers X in any vault; a request without a vault is covered by a
  grant in a named vault only when X is a 26-character item ID (titles can repeat across vaults).
- A session includes its host. An `origin` is accepted only on the remote socket, so a local caller
  cannot pose as another session. A remote session's `op` runs in `/`, and argv that makes `op` open
  a file (`policy::local_file`) is refused for it.
- Writes are approved every time and never cached.
- Every request is answered before the agent's 2-minute call times out: the approval ends within
  its budget (counted from arrival) and `op` within its timeout. An approved request whose caller
  has gone (the daemon sees the shim's connection closed) is not run. Model: `spec/Approval.tla`.
- Resolving values and running a read or write take an `Approval`, which only `Gate::approve`
  makes. `op run` and `op inject` only resolve references the gate approved; the daemon resolves them itself
  with `op read`.
- No secret value is written to a prompt, the audit log or laplus's logs. Values (and `op` output)
  are `Secret`s: no `Display`, no `Serialize` (except in `wire`), a `Debug` that hides them. `field=value` arguments are
  masked before display.
- When the daemon is unreachable the shim falls back to the real op, so 1Password's own prompt applies. On a
  remote host (only `upstream.sock`, no daemon) it never does: it fails instead.
  laplus never makes access easier than op without laplus.

## Assurance

What holds each invariant up, and what is only assumed. A reviewer who trusts this table and the
assumptions under it needs to read the checks, not the whole code. Keep it current: a new invariant
or check gets its row here.

| Invariant | Enforced by | Checked by |
|---|---|---|
| Values are shown and logged nowhere | `Secret` (no `Display`/`Serialize`); `mask_assignments`, also on refusals | `properties.rs` (masking, `classify` labels and reasons); Kani `masking_keeps_nothing_after_the_equals_sign`; `every_request_is_audited_without_values`, `requests_are_audited_without_values` (e2e); prompt snapshots |
| Every read or write runs on an approval | `Approval` is private to `gate.rs`, made only by `Gate::approve`; `read_refs` re-checks each ref | `refused_commands_never_reach_op`, `resolve_asks_only_for_items_not_yet_granted`, `denied_read_fails_and_meta_needs_no_approval` (e2e); mutants |
| Writes ask every time | `approve` caches only `Action::Read` | `writes_ask_every_time_with_values_masked`; mutants |
| A grant covers its session and item only | `ItemKey::covers`; sessions are (pid, start time) | Kani `grants_never_cover_another_item`, `title_grants_stay_in_their_vault`; `properties.rs`; `other_item_asks_again`, `other_session_asks_again`, `grant_lives_until_exactly_its_ttl`, `prune_drops_grants_of_dead_sessions`; `remote_sessions_never_share_grants_with_local_or_other_hosts` |
| Anything unclear is refused | `classify` refuses unknown commands and `$`/control characters in refs | `properties.rs` (`unknown_commands_are_denied`, `refs_with_variables_or_controls_are_refused`, `classify_is_total…`); `resolve_refuses_variable_refs_without_asking` |
| A local caller cannot pose as another session | `origin` accepted only on the remote socket | `local_socket_refuses_a_claimed_origin`, `remote_file_flags_are_refused` (e2e) |
| Answered before the agent times out; no write after the caller left | approval budget, `op` timeout, `peer_closed` before running | TLC on `spec/Approval.tla` (`Fixed` holds, `Current` fails); `approval_gets_what_is_left_of_the_budget`, `no_budget_left_denies_without_asking`, `approved_write_is_dropped_when_the_caller_left`; `sees_when_the_peer_closes` |
| Never easier than op without laplus | shim falls back to the real op (local) or fails (remote) | `daemon_down_falls_back_to_real_op`, `remote_without_the_macs_daemon_fails_instead_of_running_op_here`, `real_op_is_never_this_binary` |
| A phone approval is the owner's, for that request | passkey assertion with user verification over a per-request challenge, on the service's origin (`laplus_core::phone::verify`); one-time pairing code, 5 tries, 10 min; a passkey only right after pairing; POSTs only from the origin | `phone/tests.rs` (forged, wrong challenge, origin, rpId, flags, counter, code); mutants; `phone/server/tests.rs` (`an_approval_is_bound_to_its_own_request`, `strangers_see_and_do_nothing`, `pairing_takes_the_code_once_and_registering_once`); `phone_service_pairs_over_http_and_refuses_without_a_phone` (e2e) |
| The core does no IO | `crates/laplus-core/clippy.toml` bans; `#![forbid(unsafe_code)]` | clippy `-D warnings` in `cargo xtask verify` |

Assumed, not checked:

- **The phone's platform authenticator is honest**: it signs only after Face ID (or the
  passcode) and sets the UV flag truthfully. There is no attestation ("none"); the pairing code,
  read at the Mac, is what vouches for the phone. Anyone on the tailnet can load the page, but
  needs the code to pair and the passkey to approve.

- **Same-user code is not hostile.** laplus runs as the owner; anything else running as the owner
  can read its files, talk to 1Password's app the same way, or call the real op by path.
- **The kernel's process tree is honest**: parentage and start times from `proc_pidinfo` cannot be
  forged, and an agent is recognised by its executable's name as started.
- **A remote host's shim names its sessions truthfully** (the remote socket is reached only over
  the owner's own SSH/Tailscale).
- **`op` means what `policy.rs` thinks it means.** The classification follows the CLI as it is
  today; a new `op` version could give a known subcommand new effects.
- **macOS keeps honouring `responsibility_spawnattrs_setdisclaim`** (private API; `laplus doctor`
  notices when it stops), and 1Password's own authorization and locking behave as documented.
- **The caller check races `op`'s start**: a caller leaving between `peer_closed` and the spawn
  still gets its write run.
- **Bounds**: Kani proves within small alphabets and lengths, proptest samples, and the model
  counts time in 10-second ticks for one request at a time. The real Touch ID dialog and
  `cargo xtask install` are checked by hand.

## Testing

- `laplus-core`: unit tests next to the code, and contract tests for the whole flow in
  `gate/tests.rs` against a fake `Host`. Microseconds; this is where new behaviour is pinned down.
- `crates/laplus/tests/e2e.rs`: the real daemon in a thread, the built binary as `op`, a fake op
  script, a fake approver, and sessions under a compiled `fakeagent`. Guards the shell's wiring.
- `crates/laplus-core/tests/properties.rs`: proptest properties of the invariants (masking, grant
  scope, refusals, prompt limits, wire round trip). `gate/snapshots/`: the prompt texts (insta).
- `cargo xtask mutants`: mutation testing of the core; a surviving mutant is an untested decision.
- `cargo xtask kani`: Kani proofs (`policy.rs`, `#[cfg(kani)]`), exhaustive within small bounds.
- `cargo xtask model`: TLC on `spec/Approval.tla`. `Fixed.cfg` (the code's timeouts and the
  caller check) must hold; `Current.cfg` (before them) must still fail. Its counterexamples are
  replayed as simulation tests at the end of `gate/tests.rs`.
- At runtime: `read_refs` re-checks each reference against its `Approval`; `laplus doctor` checks a
  live install (daemon, `op` inside it, PATH, Homebrew's link, the away approver).
- Not automated: the real Touch ID dialog and `cargo xtask install`.
