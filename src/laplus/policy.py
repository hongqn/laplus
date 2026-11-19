"""Classify an `op` command line: what it touches and what approval it needs.

Kinds:
- meta:   lists names only (vault list, item list, whoami). No approval.
- read:   reveals values of specific items. Approval once per (session, item).
- inject: like read, but the references come from a template the daemon parses.
- write:  creates/changes/deletes. Approval every time, never cached.
- deny:   anything else (unknown subcommands, signin, ambiguous targets).

An item is identified by (vault, item), lower-cased. A command that names an
item without a vault gets vault "" ("any vault"); that is a different key from
the same item with its vault, which only costs an extra prompt, never a bypass.
"""

import re
from dataclasses import dataclass, field
from typing import Literal

Kind = Literal["meta", "read", "inject", "write", "deny"]
ItemKey = tuple[str, str]

# Global flags of op, and whether they take a value.
GLOBAL_VALUE_FLAGS = {"--account", "--config", "--encoding", "--format", "--session"}
GLOBAL_BOOL_FLAGS = {"--debug", "--no-color", "--iso-timestamps", "--cache"}

# Subcommand flags that take a value (used to find positionals).
VALUE_FLAGS = {
    "--vault", "--fields", "--format", "--account", "--out-file", "-o", "--file-mode",
    "--in-file", "-i", "--categories", "--tags", "--title", "--url", "--category",
    "--template", "--generate-password", "--file-name", "--expires-in", "--emails",
    "--current-vault", "--to-vault", "--archive", "--favorite",
}
# --archive/--favorite are booleans on some subcommands; treating them as
# value flags can only hide a positional, which makes a command deny, not pass.

REF_RE = re.compile(r"^op://([^/]+)/([^/]+)(/.*)?$")


@dataclass(frozen=True)
class Decision:
    kind: Kind
    items: tuple[ItemKey, ...] = ()
    why: str = ""  # for deny
    label: str = ""  # human-readable target, for prompts
    in_file: str | None = None  # inject: template file
    out_file: str | None = None  # inject: output file
    extra: dict = field(default_factory=dict)


def ref_item(ref: str) -> ItemKey | None:
    """(vault, item) of an op:// reference, or None if it isn't one we accept."""
    if "$" in ref:  # op expands variables in some references; refuse them
        return None
    m = REF_RE.match(ref.split("?", 1)[0])
    if not m:
        return None
    return (m.group(1).strip().lower(), m.group(2).strip().lower())


def strip_global(argv: list[str]) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        name = a.split("=", 1)[0]
        if name in GLOBAL_VALUE_FLAGS:
            i += 1 if "=" in a else 2
            continue
        if a in GLOBAL_BOOL_FLAGS:
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def split_args(args: list[str]) -> tuple[list[str], dict[str, str]]:
    """Positionals and {flag: value} (last wins) of subcommand arguments."""
    pos: list[str] = []
    flags: dict[str, str] = {}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos.extend(args[i + 1 :])
            break
        if a.startswith("-") and a != "-":
            name, eq, val = a.partition("=")
            if eq:
                flags[name] = val
            elif name in VALUE_FLAGS and i + 1 < len(args):
                flags[name] = args[i + 1]
                i += 1
            else:
                flags[name] = ""
            i += 1
            continue
        pos.append(a)
        i += 1
    return pos, flags


def _named_item(pos: list[str], flags: dict[str, str], what: str) -> Decision | ItemKey:
    if len(pos) != 1 or pos[0] == "-":
        return Decision("deny", why=f"name exactly one {what} on the command line (no '-' / stdin)")
    return (flags.get("--vault", "").strip().lower(), pos[0].strip().lower())


def classify(argv: list[str]) -> Decision:
    args = strip_global(argv)
    if not args or args[0] in {"--help", "-h", "--version", "-v", "help"}:
        return Decision("meta")
    cmd, rest = args[0], args[1:]
    if "--help" in rest or "-h" in rest:
        return Decision("meta")

    if cmd == "read":
        pos, flags = split_args(rest)
        if len(pos) != 1:
            return Decision("deny", why="op read takes exactly one reference")
        key = ref_item(pos[0])
        if key is None:
            return Decision("deny", why=f"not a plain op:// reference: {pos[0]!r}")
        return Decision("read", (key,), label=pos[0])

    if cmd == "inject":
        _, flags = split_args(rest)
        return Decision(
            "inject",
            in_file=flags.get("--in-file") or flags.get("-i"),
            out_file=flags.get("--out-file") or flags.get("-o"),
            extra={"file_mode": flags.get("--file-mode"), "force": "--force" in flags or "-f" in flags},
        )

    if cmd in {"whoami", "completion"}:
        return Decision("meta")

    if cmd == "account":
        sub = rest[0] if rest else ""
        if sub in {"list", "ls", "get"}:
            return Decision("meta")
        return Decision("deny", why=f"op account {sub} is not allowed through laplus")

    if cmd in {"item", "document", "vault"}:
        sub = rest[0] if rest else ""
        pos, flags = split_args(rest[1:])
        if sub in {"list", "ls", "template"} or (cmd == "vault" and sub == "get"):
            return Decision("meta")
        if sub == "get" and cmd in {"item", "document"}:
            got = _named_item(pos, flags, cmd)
            if isinstance(got, Decision):
                return got
            vault = got[0] or "*"
            return Decision("read", (got,), label=f"{cmd} '{pos[0]}' (vault: {vault})")
        if sub in {"create", "edit", "delete", "rm", "move", "share"}:
            items: tuple[ItemKey, ...] = ()
            if sub != "create" and pos:
                items = ((flags.get("--vault", "").lower(), pos[0].lower()),)
            return Decision("write", items, label=f"op {cmd} {sub} " + " ".join(mask_assignments(rest[1:])))
        return Decision("deny", why=f"op {cmd} {sub} is not allowed through laplus")

    if cmd == "run":
        return Decision("deny", why="op run is handled by the laplus shim, not the daemon")

    return Decision("deny", why=f"op {cmd} is not allowed through laplus")


ASSIGN_RE = re.compile(r"^([^=\s-][^=]*?)=(.*)$")


def mask_assignments(args: list[str]) -> list[str]:
    """Hide values in `field=value` assignments (op item create/edit) for display."""
    out = []
    for a in args:
        m = ASSIGN_RE.match(a)
        out.append(f"{m.group(1)}=***" if m and not a.startswith("-") else a)
    return out


# Template parsing for `op inject`: {{ op://... }} or a bare op://... token.
BRACED_RE = re.compile(r"\{\{\s*(op://[^}]*?)\s*\}\}")
BARE_RE = re.compile(r"(?<![\w{])op://[^\s\"'`{}<>]+")


def template_refs(text: str) -> list[str]:
    refs = [m.group(1) for m in BRACED_RE.finditer(text)]
    without_braced = BRACED_RE.sub("", text)
    refs += BARE_RE.findall(without_braced)
    seen: dict[str, None] = {}
    for r in refs:
        seen.setdefault(r, None)
    return list(seen)


ANY_REF_RE = re.compile(f"{BRACED_RE.pattern}|{BARE_RE.pattern}")


def render_template(text: str, values: dict[str, str]) -> str:
    # One pass, so a substituted value that contains "op://" is never resolved again.
    return ANY_REF_RE.sub(lambda m: values[m.group(1) or m.group(0)], text)
