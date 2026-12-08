//! Property tests: the security invariants and output contracts, checked on
//! generated inputs instead of a handful of examples.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use laplus_core::policy::{Kind, classify, is_item_id, mask_assignments};
use laplus_core::wire::Response;
use laplus_core::{Action, ItemKey, Prompt, Secret, refs};
use proptest::prelude::*;

/// Words an agent might put on an `op` command line, so generated argv look
/// like real ones and reach deep into `classify`.
fn token() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("read".to_owned()),
        Just("item".to_owned()),
        Just("get".to_owned()),
        Just("edit".to_owned()),
        Just("create".to_owned()),
        Just("delete".to_owned()),
        Just("list".to_owned()),
        Just("run".to_owned()),
        Just("inject".to_owned()),
        Just("document".to_owned()),
        Just("vault".to_owned()),
        Just("whoami".to_owned()),
        Just("--vault".to_owned()),
        Just("--fields".to_owned()),
        Just("--format".to_owned()),
        Just("--reveal".to_owned()),
        Just("--account".to_owned()),
        Just("-i".to_owned()),
        Just("-o".to_owned()),
        Just("--".to_owned()),
        Just("V".to_owned()),
        Just("I".to_owned()),
        "op://[A-Za-z]{1,4}/[A-Za-z0-9]{1,4}/[a-z]{1,4}",
        "[a-z]{1,6}=[A-Za-z0-9]{1,8}",
        "[a-zA-Z0-9$-]{1,8}",
    ]
}

/// A 1Password-style title: never 26 lowercase letters and digits (an ID).
fn title() -> impl Strategy<Value = String> {
    "[A-Za-z][A-Za-z ]{0,10}".prop_filter("titles are not IDs", |t| {
        !is_item_id(&t.trim().to_lowercase())
    })
}

fn item_id() -> impl Strategy<Value = String> {
    "[a-z0-9]{26}"
}

proptest! {
    /// `field=value` arguments never show their value, and nothing else changes.
    #[test]
    fn masking_hides_every_assigned_value(
        args in prop::collection::vec(
            prop_oneof![
                "[a-z][a-z.]{0,8}=[^\\s]{1,12}".prop_map(|s| s),
                "[a-zA-Z0-9-]{1,10}",
            ],
            0..8,
        )
    ) {
        let masked = mask_assignments(&args);
        prop_assert_eq!(masked.len(), args.len());
        for (a, m) in args.iter().zip(&masked) {
            match a.split_once('=') {
                Some((field, _)) if !a.starts_with('-') => {
                    prop_assert_eq!(m, &format!("{field}=***"));
                }
                _ => prop_assert_eq!(m, a),
            }
        }
    }

    /// Whatever the argv: no panic; a read always names what it reads; and
    /// the label and reason never carry an assigned value.
    #[test]
    fn classify_is_total_and_reads_name_their_items(
        argv in prop::collection::vec(token(), 0..8)
    ) {
        let d = classify(&argv);
        if d.kind == Kind::Read {
            prop_assert!(!d.items.is_empty(), "read without items: {argv:?}");
        }
        for a in &argv {
            if let Some((field, value)) = a.split_once('=')
                && !a.starts_with('-')
                && !field.is_empty()
                && value.len() >= 4
            {
                prop_assert!(!d.label.contains(value), "{argv:?} -> {}", d.label);
                prop_assert!(!d.why.contains(value), "{argv:?} -> {}", d.why);
            }
        }
    }

    /// Unknown commands are refused: words that are no `op` subcommand.
    #[test]
    fn unknown_commands_are_denied(word in "zz[a-z]{0,6}", rest in prop::collection::vec(token(), 0..4)) {
        let mut argv = vec![word];
        argv.extend(rest);
        prop_assert_eq!(classify(&argv).kind, Kind::Deny);
    }

    /// A grant never crosses vaults for an item named by title: titles repeat
    /// across vaults. Only a grant without a vault (approved as `op://*/X`)
    /// covers a named vault.
    #[test]
    fn title_grants_stay_in_their_vault(
        v1 in "[A-Za-z]{0,4}", v2 in "[A-Za-z]{0,4}", t in title()
    ) {
        let grant = ItemKey::new(&v1, &t);
        let request = ItemKey::new(&v2, &t);
        let expected = grant.vault == request.vault || grant.vault.is_empty();
        prop_assert_eq!(grant.covers(&request), expected);
    }

    /// IDs are unique across vaults: a grant for the ID in any vault covers a
    /// request without a vault.
    #[test]
    fn id_grants_cover_requests_without_vault(v in "[A-Za-z]{1,4}", id in item_id()) {
        prop_assert!(ItemKey::new(&v, &id).covers(&ItemKey::new("", &id)));
    }

    /// Covering is about one item: never across different items.
    #[test]
    fn grants_never_cover_another_item(
        v1 in "[A-Za-z]{0,4}", v2 in "[A-Za-z]{0,4}", a in title(), b in title()
    ) {
        prop_assume!(a.trim().to_lowercase() != b.trim().to_lowercase());
        prop_assert!(!ItemKey::new(&v1, &a).covers(&ItemKey::new(&v2, &b)));
    }

    /// `$` (shell variables) and control characters are never resolved.
    #[test]
    fn refs_with_variables_or_controls_are_refused(
        pre in "[A-Za-z/]{0,6}", bad in prop_oneof![Just('$'), Just('\n'), Just('\u{7}')], post in "[A-Za-z/]{0,6}"
    ) {
        let r = format!("op://V/{pre}{bad}{post}/f");
        prop_assert!(refs::ref_item(&r).is_none(), "{r}");
    }

    /// A value is inserted as it is, never resolved again, whatever it holds.
    #[test]
    fn rendering_never_resolves_inside_values(value in ".{0,40}") {
        let values = BTreeMap::from([
            ("op://V/I/a".to_owned(), Secret::new(value.clone())),
            ("op://V/J/b".to_owned(), Secret::new("NEVER".to_owned())),
        ]);
        let out = refs::render_template("{{ op://V/I/a }}", &values);
        prop_assert_eq!(out.expose(), &value);
    }

    /// The phone line fits its limit and keeps the session and the reason;
    /// the dialog text fits its limit.
    #[test]
    fn prompt_texts_fit_and_keep_who_and_why(
        targets in prop::collection::vec(".{0,60}", 0..30),
        session in "[a-z ·0-9]{1,30}",
        reason in "[^\\n]{0,40}",
        limit in 120usize..400,
    ) {
        let p = Prompt {
            action: Action::Read,
            targets,
            session: session.clone(),
            cwd: "/".into(),
            reason: reason.clone(),
            command: "op read x".into(),
            workspace: String::new(),
            surface: String::new(),
        };
        let brief = p.brief(limit);
        prop_assert!(brief.chars().count() <= limit);
        prop_assert!(brief.contains(&session), "{brief}");
        if !reason.is_empty() {
            prop_assert!(brief.contains(&reason), "{brief}");
        }
        prop_assert!(p.text(limit).chars().count() <= limit);
    }

    /// The wire carries output and values unchanged.
    #[test]
    fn responses_round_trip(
        rc in any::<i32>(),
        stdout in prop::collection::vec(any::<u8>(), 0..64),
        values in prop::collection::btree_map("op://[A-Z]/[a-z]{1,3}/f", ".{0,20}", 0..4),
    ) {
        let r = Response {
            rc,
            stdout: Secret::new(stdout),
            stderr: b"e".to_vec(),
            values: values.into_iter().map(|(k, v)| (k, Secret::new(v))).collect(),
        };
        let back: Response = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        prop_assert_eq!(back, r);
    }
}
