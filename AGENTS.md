# laplus

Approval gate between coding agents and the 1Password CLI on macOS. What and
why: [README.md](README.md). How the code fits together: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Commands

- `cargo xtask verify`: fmt check, clippy (`-D warnings`), all tests. Must pass before you call a change done.
- `cargo xtask fmt`: format. Do not run plain `cargo fmt` / `cargo clippy`: on this machine they resolve
  to an older rustup toolchain in `~/.cargo/bin`; xtask uses the tools next to the running `cargo`.
- Fast loops: `cargo test -p laplus-core` (decision logic, <1 s), `cargo test -p laplus --test e2e`
  (real daemon and shim processes, needs `cc`).
- Never run in automated checks: `cargo xtask install` (reloads the user's launch agent) or
  `laplus touchid` (shows a real Touch ID dialog).

## Map

- `crates/laplus-core/`: pure logic, no IO, `#![forbid(unsafe_code)]`.
  `policy.rs` classifies `op` argv · `refs.rs` op:// references and inject templates ·
  `gate.rs` the request flow over the `Host` trait · `gate/tests.rs` contract tests with a fake host ·
  `wire.rs` shim↔daemon JSON lines.
- `crates/laplus/`: macOS shell, one binary. `main.rs` dispatch (named `op` → shim) ·
  `shim.rs` · `daemon.rs` socket server and keepalive · `host.rs` the real `Host` and Touch ID approver ·
  `config.rs` env vars · `child.rs` subprocess with timeout · `macos/` the only `unsafe` code
  (process tree, peer pid, LocalAuthentication).
- `crates/laplus/tests/e2e.rs`: end-to-end tests. `xtask/`: verify/install. `launchd/`: plist template.

## Rules

- A decision (what needs approval, what is refused, what is cached) goes in `laplus-core`, with a test in
  `policy.rs` or `gate/tests.rs` written first. The shell only does IO.
- A new effect the gate needs becomes a `Host` method, implemented in `host.rs` and in the fake in
  `gate/tests.rs`.
- `unsafe` only in `crates/laplus/src/macos/`, each block with a `// SAFETY:` comment.
- Security invariants (tests guard them; do not weaken without the owner's say-so):
  secret values never reach prompts, the audit log or laplus's own logs; writes ask every time and are never
  cached; only approved references are resolved; when unsure, refuse (deny), never pass.
- Prompt text is Chinese (the owner reads it); code, comments and docs are English.
- Update README.md when behaviour visible to the user changes, and docs/ARCHITECTURE.md when a module's job
  or an invariant changes.
