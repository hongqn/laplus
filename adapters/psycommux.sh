#!/bin/sh
# laplus away approver for psycommux: shows the request on the phone with
# Approve and Decline buttons (`psycommux confirm`). See crates/laplus/src/away.rs
# for the contract. `cargo xtask install` installs it as
# ~/.local/laplus/bin/away-approver with @PSYCOMMUX@ filled in.
set -eu
in=$(cat)
field() { printf '%s' "$in" | /usr/bin/env jq -r ".$1 // empty"; }
CMUX_WORKSPACE_ID=$(field workspace) CMUX_SURFACE_ID=$(field surface) \
  exec "@PSYCOMMUX@" confirm --timeout "$(field timeout)" -- "$(field brief)"
