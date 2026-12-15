#!/bin/sh
# laplus away approver for laplus's own phone app (`laplus phone`): the request
# goes to the phone service, which pushes it to the paired phone; approving
# there needs Face ID. See crates/laplus/src/phone/mod.rs. `cargo xtask
# install` installs it as ~/.local/laplus/bin/away-approver with @LAPLUS@
# filled in.
exec "@LAPLUS@" phone ask
