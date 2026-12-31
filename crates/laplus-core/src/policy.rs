//! Classify an `op` command line: what it touches and what approval it needs.
//!
//! An item is identified by (vault, item), trimmed and lower-cased. A command
//! that names an item without a vault gets vault `""` ("any vault"). That is a
//! different key from the same item with its vault, which costs an extra
//! prompt, never a bypass.
//!
//! When in doubt, classify as [`Kind::Deny`]: a wrong guess must make a
//! command fail, not pass without approval.

use std::fmt;

use crate::refs;

/// What kind of approval a command needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Lists names only (vault list, item list, whoami). No approval.
    Meta,
    /// Reveals values of specific items. Approval once per (session, item).
    Read,
    /// Like read, but the references come from a template the gate parses.
    Inject,
    /// Creates, changes or deletes. Approval every time, never cached.
    Write,
    /// Anything else (unknown subcommands, signin, ambiguous targets).
    Deny,
}

/// (vault, item), normalized. Vault `""` means "not named".
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ItemKey {
    pub vault: String,
    pub item: String,
}

impl ItemKey {
    pub fn new(vault: &str, item: &str) -> Self {
        Self {
            vault: norm(vault),
            item: norm(item),
        }
    }

    /// Whether a grant for `self` also covers a request for `other`. A grant
    /// without a vault was approved as `op://*/item`, so it covers the item in
    /// any vault. A request without a vault is covered by a grant in a named
    /// vault only when the item is an ID: IDs are unique across vaults, titles
    /// are not, and `op` could find a same-titled item in another vault.
    pub fn covers(&self, other: &ItemKey) -> bool {
        self.item == other.item
            && (self.vault == other.vault
                || self.vault.is_empty()
                || (other.vault.is_empty() && is_item_id(&other.item)))
    }
}

/// 1Password item IDs: 26 lowercase letters and digits.
pub fn is_item_id(s: &str) -> bool {
    s.len() == 26
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

impl fmt::Display for ItemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let vault = if self.vault.is_empty() {
            "*"
        } else {
            &self.vault
        };
        write!(f, "op://{vault}/{}", self.item)
    }
}

fn norm(s: &str) -> String {
    s.trim().to_lowercase()
}

/// `op inject` arguments the gate needs to reproduce it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InjectArgs {
    pub in_file: Option<String>,
    pub out_file: Option<String>,
    pub file_mode: Option<String>,
    pub force: bool,
}

/// The classification of one `op` command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub kind: Kind,
    pub items: Vec<ItemKey>,
    /// Why it is denied (only for [`Kind::Deny`]).
    pub why: String,
    /// Human-readable target for prompts; secret-free.
    pub label: String,
    /// Only for [`Kind::Inject`].
    pub inject: InjectArgs,
}

impl Decision {
    fn of(kind: Kind) -> Self {
        Self {
            kind,
            items: vec![],
            why: String::new(),
            label: String::new(),
            inject: InjectArgs::default(),
        }
    }
    fn meta() -> Self {
        Self::of(Kind::Meta)
    }
    /// A refusal. Reasons quote the agent's words, so `field=value` words in
    /// them are masked like a command line.
    fn deny(why: impl Into<String>) -> Self {
        let words: Vec<String> = why.into().split(' ').map(str::to_owned).collect();
        Self {
            why: mask_assignments(&words).join(" "),
            ..Self::of(Kind::Deny)
        }
    }
    fn read(item: ItemKey, label: String) -> Self {
        Self {
            items: vec![item],
            label,
            ..Self::of(Kind::Read)
        }
    }
}

/// Global flags of `op` that take a value.
const GLOBAL_VALUE_FLAGS: &[&str] = &[
    "--account",
    "--config",
    "--encoding",
    "--format",
    "--session",
];
/// Global boolean flags of `op`.
const GLOBAL_BOOL_FLAGS: &[&str] = &["--debug", "--no-color", "--iso-timestamps", "--cache"];

/// Subcommand flags that take a value (used to find positionals).
/// `--archive`/`--favorite` are booleans on some subcommands; treating them as
/// value flags can only hide a positional, which makes a command deny, not pass.
const VALUE_FLAGS: &[&str] = &[
    "--vault",
    "--fields",
    "--format",
    "--account",
    "--out-file",
    "-o",
    "--file-mode",
    "--in-file",
    "-i",
    "--categories",
    "--tags",
    "--title",
    "--url",
    "--category",
    "--template",
    "--generate-password",
    "--file-name",
    "--expires-in",
    "--emails",
    "--current-vault",
    "--to-vault",
    "--archive",
    "--favorite",
];

/// `argv` without `op`'s global flags. The first element is the subcommand.
pub fn strip_global(argv: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len());
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        let name = a.split_once('=').map_or(a.as_str(), |(n, _)| n);
        if GLOBAL_VALUE_FLAGS.contains(&name) {
            if !a.contains('=') {
                it.next(); // the flag's value
            }
        } else if !GLOBAL_BOOL_FLAGS.contains(&a.as_str()) {
            out.push(a.clone());
        }
    }
    out
}

/// The subcommand of an `op` argv (`run`, `read`, ...), if any.
pub fn subcommand(argv: &[String]) -> Option<String> {
    strip_global(argv).into_iter().next()
}

/// Positionals and flags (last value wins; `""` for boolean flags).
struct Args {
    pos: Vec<String>,
    flags: Vec<(String, String)>,
}

impl Args {
    fn parse(args: &[String]) -> Self {
        let mut pos = vec![];
        let mut flags: Vec<(String, String)> = vec![];
        // Iterators, not indices: a mutant cannot turn this into an endless
        // loop that pushes until the machine runs out of memory.
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if a == "--" {
                pos.extend(it.cloned());
                break;
            }
            if a.starts_with('-') && a != "-" {
                if let Some((name, val)) = a.split_once('=') {
                    flags.push((name.into(), val.into()));
                } else if VALUE_FLAGS.contains(&a.as_str())
                    && let Some(val) = it.next()
                {
                    flags.push((a.clone(), val.clone()));
                } else {
                    flags.push((a.clone(), String::new()));
                }
            } else {
                pos.push(a.clone());
            }
        }
        Self { pos, flags }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// The first of `names` that is set to a non-empty value.
    fn value(&self, names: &[&str]) -> Option<String> {
        names
            .iter()
            .filter_map(|n| self.get(n))
            .find(|v| !v.is_empty())
            .map(str::to_owned)
    }
}

/// Classify an `op` argv (without the leading `op`).
pub fn classify(argv: &[String]) -> Decision {
    let args = strip_global(argv);
    let Some((cmd, rest)) = args.split_first() else {
        return Decision::meta();
    };
    if ["--help", "-h", "--version", "-v", "help"].contains(&cmd.as_str()) {
        return Decision::meta();
    }
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Decision::meta();
    }
    let sub = rest.first().map_or("", String::as_str);

    match cmd.as_str() {
        "read" => {
            let a = Args::parse(rest);
            let [reference] = a.pos.as_slice() else {
                return Decision::deny("op read takes exactly one reference");
            };
            match refs::ref_item(reference) {
                Some(key) => Decision::read(key, reference.clone()),
                None => Decision::deny(format!("not a plain op:// reference: {reference:?}")),
            }
        }
        "inject" => {
            let a = Args::parse(rest);
            Decision {
                inject: InjectArgs {
                    in_file: a.value(&["--in-file", "-i"]),
                    out_file: a.value(&["--out-file", "-o"]),
                    file_mode: a.value(&["--file-mode"]),
                    force: a.has("--force") || a.has("-f"),
                },
                ..Decision::of(Kind::Inject)
            }
        }
        "whoami" | "completion" => Decision::meta(),
        "account" if ["list", "ls", "get"].contains(&sub) => Decision::meta(),
        "account" => Decision::deny(format!("op account {sub} is not allowed through laplus")),
        "item" | "document" | "vault" => classify_object(cmd, sub, &rest[rest.len().min(1)..]),
        "run" => Decision::deny("op run is handled by the laplus shim, not the daemon"),
        _ => Decision::deny(format!("op {cmd} is not allowed through laplus")),
    }
}

fn classify_object(cmd: &str, sub: &str, rest: &[String]) -> Decision {
    let a = Args::parse(rest);
    let vault = a.get("--vault").unwrap_or("");
    if ["list", "ls", "template"].contains(&sub) || (cmd == "vault" && sub == "get") {
        return Decision::meta();
    }
    if sub == "get" && cmd != "vault" {
        let [name] = a.pos.as_slice() else {
            return Decision::deny(format!(
                "name exactly one {cmd} on the command line (no '-' / stdin)"
            ));
        };
        if name == "-" {
            return Decision::deny(format!(
                "name exactly one {cmd} on the command line (no '-' / stdin)"
            ));
        }
        // As an op:// reference is shown: "Vault › name", or the name alone
        // when no vault is named; a document says so.
        let mut shown = if vault.is_empty() {
            name.clone()
        } else {
            format!("{vault} › {name}")
        };
        if cmd == "document" {
            shown.push_str(" (document)");
        }
        return Decision::read(ItemKey::new(vault, name), shown);
    }
    if ["create", "edit", "delete", "rm", "move", "share"].contains(&sub) {
        let items = match a.pos.first() {
            Some(name) if sub != "create" => vec![ItemKey::new(vault, name)],
            _ => vec![],
        };
        let label = format!("op {cmd} {sub} {}", mask_assignments(rest).join(" "));
        return Decision {
            items,
            label: label.trim_end().into(),
            ..Decision::of(Kind::Write)
        };
    }
    Decision::deny(format!("op {cmd} {sub} is not allowed through laplus"))
}

/// Flags whose value is a path that `op` opens.
const FILE_FLAGS: &[&str] = &["--out-file", "-o", "--in-file", "-i", "--template"];

/// The part of `argv` that makes `op` open a file of the machine it runs on, if
/// any: a file flag, or `document create/edit`, which take the document's path.
/// A request from another host must not do that: the path names a file there,
/// and `op` would open the one on the Mac.
pub fn local_file(argv: &[String]) -> Option<String> {
    let args = strip_global(argv);
    let (cmd, rest) = args.split_first()?;
    let a = Args::parse(rest);
    if let Some((flag, _)) = a
        .flags
        .iter()
        .find(|(n, _)| FILE_FLAGS.contains(&n.as_str()))
    {
        return Some(flag.clone());
    }
    let sub = rest.first().map_or("", String::as_str);
    (cmd == "document" && ["create", "edit"].contains(&sub)).then(|| format!("document {sub}"))
}

/// Whether `argv` accepts an optional JSON template on standard input
/// (`op item create`, when not given a `--template` file).
pub fn accepts_optional_stdin(argv: &[String]) -> bool {
    let args = strip_global(argv);
    let [cmd, sub, rest @ ..] = args.as_slice() else {
        return false;
    };
    if cmd != "item" || sub != "create" {
        return false;
    }
    let a = Args::parse(rest);
    matches!(a.get("--template"), None | Some("-"))
}

/// Hide values in `field=value` assignments (op item create/edit) for display.
pub fn mask_assignments(args: &[String]) -> Vec<String> {
    args.iter()
        .map(|a| match a.split_once('=') {
            Some((field, _))
                if !a.starts_with('-')
                    && !field.is_empty()
                    && !field.starts_with(char::is_whitespace) =>
            {
                format!("{field}=***")
            }
            _ => a.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }
    fn c(args: &[&str]) -> Decision {
        classify(&v(args))
    }
    fn key(vault: &str, item: &str) -> ItemKey {
        ItemKey::new(vault, item)
    }

    #[test]
    fn local_file_finds_paths_op_would_open() {
        let f = |args: &[&str]| local_file(&v(args));
        assert_eq!(f(&["read", "op://V/I/f"]), None);
        assert_eq!(f(&["item", "get", "X", "--vault", "V"]), None);
        assert_eq!(f(&["inject"]), None);
        assert_eq!(
            f(&["read", "op://V/I/f", "--out-file", "k"]).as_deref(),
            Some("--out-file")
        );
        assert_eq!(f(&["read", "-o=k", "op://V/I/f"]).as_deref(), Some("-o"));
        assert_eq!(f(&["inject", "-i", "t.env"]).as_deref(), Some("-i"));
        assert_eq!(
            f(&["--account", "me", "item", "create", "--template", "t.json"]).as_deref(),
            Some("--template")
        );
        assert_eq!(
            f(&["document", "create", "cert.pem", "--title", "C"]).as_deref(),
            Some("document create")
        );
        assert_eq!(
            f(&["document", "edit", "C", "cert.pem"]).as_deref(),
            Some("document edit")
        );
        assert_eq!(f(&["document", "get", "C"]), None);
    }

    #[test]
    fn accepts_optional_stdin_only_for_item_create_without_template_file() {
        let ok = |args: &[&str]| accepts_optional_stdin(&v(args));
        assert!(ok(&["item", "create"]));
        assert!(ok(&["--account", "me", "item", "create", "--vault", "V"]));
        assert!(ok(&["item", "create", "--template", "-"]));
        assert!(!ok(&["item", "create", "--template", "t.json"]));
        assert!(!ok(&["item", "create", "--template=t.json"]));
        assert!(!ok(&["item", "edit", "Foo"]));
        assert!(!ok(&["item", "get", "Foo"]));
        assert!(!ok(&["read", "op://V/I/f"]));
        assert!(!ok(&["inject"]));
        assert!(!ok(&[]));
    }

    #[test]
    fn read_names_one_item() {
        let d = c(&["read", "op://Private/GitHub Token/credential"]);
        assert_eq!(d.kind, Kind::Read);
        assert_eq!(d.items, vec![key("private", "github token")]);
    }

    #[test]
    fn read_with_global_flags_and_query() {
        let d = c(&[
            "--account",
            "me",
            "read",
            "-n",
            "op://V/I/sec/f?attribute=otp",
        ]);
        assert_eq!((d.kind, d.items), (Kind::Read, vec![key("v", "i")]));
        let d = c(&["--account=me", "--debug", "read", "op://V/I/f"]);
        assert_eq!(d.kind, Kind::Read);
    }

    #[test]
    fn read_refuses_variables_and_garbage() {
        assert_eq!(c(&["read", "op://$VAULT/I/f"]).kind, Kind::Deny);
        assert_eq!(c(&["read", "not-a-ref"]).kind, Kind::Deny);
        assert_eq!(c(&["read"]).kind, Kind::Deny);
        assert_eq!(c(&["read", "op://V/I/a", "op://V/I/b"]).kind, Kind::Deny);
    }

    #[test]
    fn item_get_keys_by_vault_and_name() {
        let d = c(&[
            "item",
            "get",
            "Cloudflare",
            "--vault",
            "Dev",
            "--fields",
            "credential",
            "--reveal",
        ]);
        assert_eq!(
            (d.kind, d.items),
            (Kind::Read, vec![key("dev", "cloudflare")])
        );
        assert_eq!(
            c(&["item", "get", "Cloudflare"]).items,
            vec![key("", "cloudflare")]
        );
        assert_eq!(
            c(&["document", "get", "Cert", "--vault=Ops"]).items,
            vec![key("ops", "cert")]
        );
    }

    #[test]
    fn item_get_from_stdin_or_ambiguous_is_denied() {
        for argv in [
            &["item", "get", "-"][..],
            &["item", "get"],
            &["item", "get", "a", "b"],
        ] {
            assert_eq!(c(argv).kind, Kind::Deny, "{argv:?}");
        }
    }

    #[test]
    fn meta_commands() {
        for argv in [
            &["vault", "list"][..],
            &["item", "list", "--vault", "x"],
            &["whoami"],
            &["--version"],
            &[],
            &["item", "get", "--help"],
            &["account", "list"],
            &["item", "template", "list"],
            &["vault", "get", "Dev"],
        ] {
            assert_eq!(c(argv).kind, Kind::Meta, "{argv:?}");
        }
    }

    #[test]
    fn writes_name_their_item_and_mask_values() {
        let d = c(&["item", "edit", "Foo", "--vault", "V", "password=hunter2"]);
        assert_eq!(
            (d.kind, d.items.clone()),
            (Kind::Write, vec![key("v", "foo")])
        );
        assert!(!d.label.contains("hunter2"), "{}", d.label);
        assert!(d.label.contains("password=***"));
        let d = c(&["item", "create", "--category", "login", "password=x"]);
        assert_eq!((d.kind, d.items.len()), (Kind::Write, 0));
    }

    #[test]
    fn mask_keeps_flags() {
        assert_eq!(
            mask_assignments(&v(&["--vault", "V", "username=bob", "--x=y"])),
            v(&["--vault", "V", "username=***", "--x=y"])
        );
    }

    #[test]
    fn denied_commands() {
        for argv in [
            &["signin"][..],
            &["account", "add"],
            &["user", "list"],
            &["run", "--", "env"],
            &["service-account", "create"],
            &["item", "frobnicate"],
            &["item"],
        ] {
            assert_eq!(c(argv).kind, Kind::Deny, "{argv:?}");
        }
    }

    #[test]
    fn inject_flags() {
        let d = c(&[
            "inject",
            "-i",
            "tpl.env",
            "-o",
            "out.env",
            "--force",
            "--file-mode",
            "0640",
        ]);
        assert_eq!(d.kind, Kind::Inject);
        assert_eq!(
            d.inject,
            InjectArgs {
                in_file: Some("tpl.env".into()),
                out_file: Some("out.env".into()),
                file_mode: Some("0640".into()),
                force: true
            }
        );
        assert_eq!(c(&["inject"]).inject, InjectArgs::default());
    }

    #[test]
    fn subcommand_skips_global_flags() {
        assert_eq!(
            subcommand(&v(&["--account", "me", "run", "--", "env"])).as_deref(),
            Some("run")
        );
        assert_eq!(subcommand(&v(&[])), None);
    }

    #[test]
    fn item_keys_display_as_references() {
        assert_eq!(ItemKey::new("", "GitHub").to_string(), "op://*/github");
        assert_eq!(ItemKey::new("Dev", "GitHub").to_string(), "op://dev/github");
    }

    #[test]
    fn refusals_say_why() {
        assert!(
            c(&["frobnicate"])
                .why
                .contains("op frobnicate is not allowed")
        );
        assert!(
            c(&["account", "add"])
                .why
                .contains("op account add is not allowed")
        );
        assert!(
            c(&["run", "--", "env"])
                .why
                .contains("handled by the laplus shim")
        );
    }

    #[test]
    fn arguments_after_double_dash_are_positional() {
        let d = c(&["item", "get", "--vault", "V", "--", "GitHub"]);
        assert_eq!(d.items, vec![key("V", "GitHub")]);
    }

    /// Found by the property test: a global flag took the subcommand as its
    /// value and the refusal quoted `field=value` as the command.
    #[test]
    fn refusals_mask_assigned_values() {
        let d = c(&["--format", "read", "password=hunter2"]);
        assert_eq!(d.kind, Kind::Deny);
        assert!(!d.why.contains("hunter2"), "{}", d.why);
    }
}

/// Kani proofs: exhaustive over every input within the bounds below, where
/// the property tests only sample. Run with `cargo xtask kani`. Inputs are
/// drawn from small alphabets that still hit every branch (`=`, `-`, letters
/// and digits), which keeps the solver fast.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// A string of exactly `N` bytes, each one of `alphabet`.
    fn word<const N: usize>(alphabet: &[u8]) -> String {
        let bytes: [u8; N] = kani::any();
        kani::assume(bytes.iter().all(|b| alphabet.contains(b)));
        String::from_utf8(bytes.to_vec()).unwrap_or_default()
    }

    /// Normalized keys (what `ItemKey::new` produces): lowercase, trimmed.
    fn key(vault: String, item: String) -> ItemKey {
        ItemKey { vault, item }
    }

    /// A grant for an item named by title (short: never an ID) covers a
    /// request only in its own vault, or in any vault if it had none, and
    /// a request without a vault only if the grant had none either.
    #[kani::proof]
    #[kani::unwind(4)]
    fn title_grants_stay_in_their_vault() {
        let item = word::<2>(b"ab");
        let (v1, v2) = (word::<1>(b"xy"), word::<1>(b"xy"));
        let unscoped = key(String::new(), item.clone());
        let g = key(v1, item.clone());
        let r = key(v2, item);
        assert_eq!(g.covers(&r), g.vault == r.vault);
        assert!(
            !g.covers(&unscoped),
            "a vault grant of a title never covers op://*/title"
        );
        assert!(unscoped.covers(&r) && unscoped.covers(&g));
    }

    /// Covering never crosses items.
    #[kani::proof]
    #[kani::unwind(4)]
    fn grants_never_cover_another_item() {
        let (a, b) = (word::<2>(b"ab"), word::<2>(b"ab"));
        let (v1, v2) = (word::<1>(b"x"), word::<1>(b"x"));
        let (g, r) = (key(v1, a), key(v2, b));
        if g.covers(&r) {
            assert_eq!(g.item, r.item);
        }
    }

    /// `field=value` comes out as `field=***`: nothing of the value is kept.
    /// Anything else comes out unchanged.
    #[kani::proof]
    #[kani::unwind(8)]
    fn masking_keeps_nothing_after_the_equals_sign() {
        let a = word::<4>(b"a=-");
        let masked = mask_assignments(std::slice::from_ref(&a));
        match a.split_once('=') {
            Some((field, _)) if !a.starts_with('-') && !field.is_empty() => {
                assert!(masked[0].starts_with(field));
                assert!(masked[0].ends_with("=***"));
                assert_eq!(masked[0].len(), field.len() + 4);
            }
            _ => assert_eq!(masked[0], a),
        }
    }
}
