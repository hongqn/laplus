#!/bin/sh
# laplus away approver for psycommux: shows the request on the phone with
# Approve and Decline buttons (`psycommux confirm`), in layers: what, which
# items, why, from where. See crates/laplus/src/away.rs for the contract.
# `cargo xtask install` installs it as ~/.local/laplus/bin/away-approver with
# @PSYCOMMUX@ filled in.
set -eu
in=$(cat)
field() { printf '%s' "$in" | /usr/bin/env jq -r ".$1 // empty"; }
# Every argument shell-quoted by jq (@sh), so eval sees only quoted words.
args=$(printf '%s' "$in" | /usr/bin/env jq -r '
  ["--timeout", (.timeout | tostring), "--headline", .headline]
  + [.targets[] | ("--item", .)]
  + ["--reason", .reason]
  + [.details[] | ("--detail", .)]
  + ["--", .brief] | @sh')
eval "set -- $args"
CMUX_WORKSPACE_ID=$(field workspace) CMUX_SURFACE_ID=$(field surface) \
  exec "@PSYCOMMUX@" confirm "$@"
