//! `op://` secret references and `op inject` templates.
//!
//! A template reference is either braced, `{{ op://vault/item/field }}`, or a
//! bare `op://...` token (not preceded by a word character or `{`, ending at
//! whitespace, a quote, a backtick, `{`, `}`, `<` or `>`).

use std::collections::BTreeMap;

use crate::secret::Secret;

use crate::policy::ItemKey;

/// (vault, item) of an `op://` reference, or `None` if laplus will not resolve it.
///
/// Refused: anything with `$` (op expands variables in some references), control
/// characters, or fewer than vault and item. A `?query` suffix is ignored.
pub fn ref_item(reference: &str) -> Option<ItemKey> {
    if reference.contains('$') || reference.chars().any(char::is_control) {
        return None;
    }
    let path = reference.split('?').next()?.strip_prefix("op://")?;
    let mut parts = path.splitn(3, '/');
    let vault = parts.next().filter(|s| !s.is_empty())?;
    let item = parts.next().filter(|s| !s.is_empty())?;
    Some(ItemKey::new(vault, item))
}

/// One reference found in a template.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found<'a> {
    /// Byte range of the whole match (braces included) in the template.
    start: usize,
    end: usize,
    reference: &'a str,
    braced: bool,
}

/// All references, left to right, never overlapping.
fn scan(text: &str) -> Vec<Found<'_>> {
    let mut out = vec![];
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        if let Some(f) = braced_at(text, i) {
            i = f.end;
            out.push(f);
        } else if let Some(f) = bare_at(text, i) {
            i = f.end;
            out.push(f);
        } else {
            i += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    out
}

/// `{{ op://... }}` starting at byte `i`.
fn braced_at(text: &str, i: usize) -> Option<Found<'_>> {
    let inner = text[i..].strip_prefix("{{")?;
    let body_start = i + 2 + (inner.len() - inner.trim_start().len());
    let body = &text[body_start..];
    if !body.starts_with("op://") {
        return None;
    }
    let close = body.find('}')?;
    if !body[close..].starts_with("}}") {
        return None;
    }
    let reference = body[..close].trim_end();
    Some(Found {
        start: i,
        end: body_start + close + 2,
        reference,
        braced: true,
    })
}

/// A bare `op://...` token starting at byte `i`.
fn bare_at(text: &str, i: usize) -> Option<Found<'_>> {
    if !text[i..].starts_with("op://") {
        return None;
    }
    let prev = text[..i].chars().next_back();
    if prev.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '{') {
        return None;
    }
    let stop = |c: char| c.is_whitespace() || "\"'`{}<>".contains(c);
    let len = text[i + 5..].find(stop).unwrap_or(text.len() - i - 5);
    if len == 0 {
        return None;
    }
    Some(Found {
        start: i,
        end: i + 5 + len,
        reference: &text[i..i + 5 + len],
        braced: false,
    })
}

/// The distinct references in a template: braced ones first, then bare ones,
/// each in order of first appearance.
pub fn template_refs(text: &str) -> Vec<String> {
    let found = scan(text);
    let mut out: Vec<String> = vec![];
    for braced in [true, false] {
        for f in found.iter().filter(|f| f.braced == braced) {
            if !out.iter().any(|r| r == f.reference) {
                out.push(f.reference.to_owned());
            }
        }
    }
    out
}

/// Replace every reference with its value, in one pass, so a value that itself
/// contains `op://` is never resolved again. References missing from `values`
/// are left as they are.
pub fn render_template(text: &str, values: &BTreeMap<String, Secret<String>>) -> Secret<String> {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for f in scan(text) {
        out.push_str(&text[last..f.start]);
        match values.get(f.reference) {
            Some(v) => out.push_str(v.expose()),
            None => out.push_str(&text[f.start..f.end]),
        }
        last = f.end;
    }
    out.push_str(&text[last..]);
    Secret::new(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ref_item_normalizes_and_refuses() {
        assert_eq!(ref_item("op://A b/C d/e"), Some(ItemKey::new("a b", "c d")));
        assert_eq!(
            ref_item("op://V/I/f?attribute=otp"),
            Some(ItemKey::new("v", "i"))
        );
        assert_eq!(ref_item("op://V/I"), Some(ItemKey::new("v", "i")));
        assert_eq!(ref_item("op://only-vault"), None);
        assert_eq!(ref_item("op:///I/f"), None);
        assert_eq!(ref_item("op://$V/I/f"), None);
        assert_eq!(ref_item("op://V/I/f\nx"), None);
        assert_eq!(ref_item("https://V/I"), None);
    }

    #[test]
    fn template_refs_braced_then_bare_deduplicated() {
        let text = "A={{ op://V/I/a }}\nB=op://V/J/b\nC={{op://V/I/a}}\n";
        assert_eq!(template_refs(text), vec!["op://V/I/a", "op://V/J/b"]);
    }

    #[test]
    fn bare_refs_stop_at_delimiters_and_need_a_boundary() {
        assert_eq!(
            template_refs(r#"x="op://V/I/f" y=<op://V/J/g>"#),
            vec!["op://V/I/f", "op://V/J/g"]
        );
        assert!(template_refs("xop://V/I/f").is_empty());
        assert!(template_refs("op://").is_empty());
    }

    #[test]
    fn bare_refs_need_a_word_boundary_and_may_end_the_text() {
        assert_eq!(template_refs("A=op://V/I/f"), vec!["op://V/I/f"]);
        assert!(template_refs("_op://V/I/f").is_empty());
        assert!(template_refs("{op://V/I/f").is_empty());
        assert!(template_refs("aop://V/I/f").is_empty());
    }

    #[test]
    fn render_replaces_all_forms() {
        let text = "A={{ op://V/I/a }}\nB=op://V/J/b\nC={{op://V/I/a}}\n";
        let values = BTreeMap::from([
            ("op://V/I/a".into(), Secret::new("1".into())),
            ("op://V/J/b".into(), Secret::new("2".into())),
        ]);
        assert_eq!(render_template(text, &values).expose(), "A=1\nB=2\nC=1\n");
    }

    #[test]
    fn render_does_not_resolve_inside_values() {
        let values = BTreeMap::from([("op://V/I/a".into(), Secret::new("x op://V/J/b".into()))]);
        assert_eq!(
            render_template("{{ op://V/I/a }}", &values).expose(),
            "x op://V/J/b"
        );
    }

    #[test]
    fn render_keeps_unknown_refs_and_unicode() {
        let values = BTreeMap::new();
        assert_eq!(
            render_template("é {{ op://V/I/a }} ü", &values).expose(),
            "é {{ op://V/I/a }} ü"
        );
    }
}
