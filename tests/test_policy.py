from laplus.policy import classify, mask_assignments, ref_item, render_template, template_refs


def test_read_names_one_item():
    d = classify(["read", "op://Private/GitHub Token/credential"])
    assert d.kind == "read"
    assert d.items == (("private", "github token"),)


def test_read_with_global_flags_and_query():
    d = classify(["--account", "me", "read", "-n", "op://V/I/sec/f?attribute=otp"])
    assert d.kind == "read" and d.items == (("v", "i"),)


def test_read_refuses_variables_and_garbage():
    assert classify(["read", "op://$VAULT/I/f"]).kind == "deny"
    assert classify(["read", "not-a-ref"]).kind == "deny"
    assert classify(["read"]).kind == "deny"


def test_item_get_keys_by_vault_and_name():
    d = classify(["item", "get", "Cloudflare", "--vault", "Dev", "--fields", "credential", "--reveal"])
    assert d.kind == "read" and d.items == (("dev", "cloudflare"),)
    d = classify(["item", "get", "Cloudflare"])
    assert d.items == (("", "cloudflare"),)


def test_item_get_from_stdin_is_denied():
    assert classify(["item", "get", "-"]).kind == "deny"
    assert classify(["item", "get"]).kind == "deny"
    assert classify(["item", "get", "a", "b"]).kind == "deny"


def test_meta_commands():
    for argv in (["vault", "list"], ["item", "list", "--vault", "x"], ["whoami"], ["--version"],
                 ["item", "get", "--help"], ["account", "list"], ["item", "template", "list"]):
        assert classify(argv).kind == "meta", argv


def test_writes_and_masking():
    d = classify(["item", "edit", "Foo", "--vault", "V", "password=hunter2"])
    assert d.kind == "write" and d.items == (("v", "foo"),)
    assert "hunter2" not in d.label
    assert mask_assignments(["--vault", "V", "username=bob"]) == ["--vault", "V", "username=***"]
    assert classify(["item", "create", "--category", "login", "password=x"]).kind == "write"


def test_denied_commands():
    for argv in (["signin"], ["account", "add"], ["user", "list"], ["run", "--", "env"],
                 ["service-account", "create"], ["item", "frobnicate"]):
        assert classify(argv).kind == "deny", argv


def test_inject_flags():
    d = classify(["inject", "-i", "tpl.env", "-o", "out.env", "--force"])
    assert d.kind == "inject" and d.in_file == "tpl.env" and d.out_file == "out.env" and d.extra["force"]


def test_template_refs_and_render():
    text = "A={{ op://V/I/a }}\nB=op://V/J/b\nC={{op://V/I/a}}\n"
    assert template_refs(text) == ["op://V/I/a", "op://V/J/b"]
    out = render_template(text, {"op://V/I/a": "1", "op://V/J/b": "2"})
    assert out == "A=1\nB=2\nC=1\n"


def test_render_does_not_resolve_inside_values():
    assert render_template("{{ op://V/I/a }}", {"op://V/I/a": "x op://V/J/b"}) == "x op://V/J/b"


def test_ref_item():
    assert ref_item("op://A b/C d/e") == ("a b", "c d")
    assert ref_item("op://only-vault") is None
