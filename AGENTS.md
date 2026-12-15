# laplus

Approval gate between coding agents and the 1Password CLI on macOS. What and
why: [README.md](README.md). How the code fits together: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Checks

`cargo xtask verify` (fmt, clippy `-D warnings`, all tests) is done-or-not: a change is done when it is
green. The pre-commit hook runs it after gitleaks; run `cargo xtask hooks` once per clone. `cargo xtask fmt`
formats.

Tight loops: `cargo test -p laplus-core` (decisions, <1 s), `cargo test -p laplus --test e2e` (real daemon
and shim processes).

Deeper checks, by what you changed:

- A decision in `laplus-core`: `cargo xtask mutants`. Every surviving mutant is behaviour no test pins
  down; add the test.
- `ItemKey::covers` or `mask_assignments`: `cargo xtask kani` (proofs in `policy.rs`).
- Timeouts, the approval flow, or what happens when a caller goes away: update `spec/Approval.tla`
  and run `cargo xtask model`.
- Prompt text: the snapshots in `crates/laplus-core/src/gate/snapshots/` show what the owner sees.
  Review the diff (`cargo insta review`) as you would a UI change.

`cargo xtask install` reloads the owner's launch agent and `laplus touchid` shows a real Touch ID
dialog: both are for the owner to run.

## When something goes wrong

Make it go red first. Before fixing a bug, add the check that catches it (test, property, snapshot,
lint, model), watch it fail, then fix. The checks above exist because each one caught something.

## Map

- `crates/laplus-core/`: every decision, no IO (clippy bans IO here: `crates/laplus-core/clippy.toml`).
  `policy.rs` classifies `op` argv · `refs.rs` op:// references and templates · `gate.rs` the request
  flow over the `Host` trait · `gate/tests.rs` contract and simulation tests with a fake host ·
  `secret.rs` `Secret` · `wire.rs` shim↔daemon JSON lines · `phone.rs` passkey approvals and
  pairing codes · `tests/properties.rs` property tests.
- `crates/laplus/`: the macOS shell, one binary (named `op`, it is the shim). `unsafe` lives only in
  `macos/`. `doctor.rs` checks a live install end to end. `phone/` and `web/`: the phone app
  (`laplus phone`, its own process).
- `spec/`: the TLA+ model. `xtask/`: the tasks above. `adapters/`: away approvers.

## Rules

- A decision (what needs approval, what is refused, what is cached, how long anything waits) goes in
  `laplus-core` with its test. A new effect becomes a `Host` method, implemented in `host.rs` and in
  the fake in `gate/tests.rs`.
- The security invariants are the owner's: values stay inside `Secret` (shown nowhere, logged nowhere),
  every read or write runs on an `Approval`, writes ask every time, and anything unclear is refused.
  The types and tests enforce them; changing those types, the clippy bans or the model's invariants
  needs the owner's yes.
- Everything is English: prompts, code, comments and docs.
- Update README.md when behaviour the user sees changes, and docs/ARCHITECTURE.md when a module's job
  or an invariant changes.
