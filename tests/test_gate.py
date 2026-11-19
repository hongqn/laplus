"""End to end: real daemon (in a thread), real shim processes, a fake `op` and
a fake approver. Fake agent sessions are copies of /bin/sh named `fakeagent`."""

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from laplus.approve import Answer, Request
from laplus.daemon import Gate, Server

FAKE_OP = """#!/bin/sh
case "$1" in
  read) for a; do last="$a"; done; printf 'VALUE[%s]' "$last" ;;
  vault) echo "VAULTS" ;;
  item) echo "ITEM $*" ;;
  *) echo "OP $*" ;;
esac
"""


class FakeApprover:
    def __init__(self):
        self.asked: list[Request] = []
        self.answer = True

    def ask(self, req: Request) -> Answer:
        self.asked.append(req)
        return Answer(self.answer, "" if self.answer else "denied by test")


@pytest.fixture
def env():
    d = Path(tempfile.mkdtemp(dir="/tmp", prefix="lpl"))  # AF_UNIX paths are short
    op = d / "op"
    op.write_text(FAKE_OP)
    op.chmod(op.stat().st_mode | stat.S_IEXEC)
    agent = d / "fakeagent"  # stays the parent of the shell it runs (copied /bin/sh gets killed)
    (d / "fa.c").write_text('#include <stdlib.h>\n#include <sys/wait.h>\n'
                            'int main(int c, char **v) { int s = system(v[2]); return WEXITSTATUS(s); }\n')
    subprocess.run(["cc", "-o", str(agent), str(d / "fa.c")], check=True)
    approver = FakeApprover()
    gate = Gate(approver, real_op=str(op), audit_path=d / "audit.jsonl",
                agent_names=frozenset({"fakeagent"}))
    srv = Server(d / "laplus.sock", gate)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield {"dir": d, "agent": agent, "approver": approver, "gate": gate}
    srv.shutdown()
    srv.server_close()
    shutil.rmtree(d, ignore_errors=True)


def session(env, script: str, extra_env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a shell script inside one fake agent session; `op` is the shim."""
    shim = f"{sys.executable} -m laplus.shim"
    e = os.environ | {
        "LAPLUS_STATE_DIR": str(env["dir"]), "LAPLUS_REAL_OP": str(env["dir"] / "op"),
        "LAPLUS_AGENT_NAMES": "fakeagent", "PYTHONPATH": str(Path(__file__).parents[1] / "src"),
    } | (extra_env or {})
    e.pop("OP_SERVICE_ACCOUNT_TOKEN", None)
    return subprocess.run([str(env["agent"]), "-c", script.replace("op ", shim + " ")],
                          capture_output=True, text=True, env=e, cwd=env["dir"], timeout=60)


def test_same_session_same_item_asks_once(env):
    r = session(env, "op read op://V/I/a; echo; op read op://V/I/b; echo; op item get I --vault V")
    assert r.returncode == 0, r.stderr
    assert "VALUE[op://V/I/a]" in r.stdout and "VALUE[op://V/I/b]" in r.stdout
    assert len(env["approver"].asked) == 1


def test_other_item_asks_again(env):
    r = session(env, "op read op://V/I/a; op read op://V/J/a")
    assert r.returncode == 0, r.stderr
    assert len(env["approver"].asked) == 2


def test_other_session_asks_again(env):
    session(env, "op read op://V/I/a")
    session(env, "op read op://V/I/a")
    assert len(env["approver"].asked) == 2


def test_denied_read_returns_error_and_grants_nothing(env):
    env["approver"].answer = False
    r = session(env, "op read op://V/I/a")
    assert r.returncode == 1 and "denied" in r.stderr and "VALUE" not in r.stdout
    env["approver"].answer = True
    r = session(env, "op read op://V/I/a")
    assert r.returncode == 0


def test_meta_needs_no_approval(env):
    r = session(env, "op vault list; op item list")
    assert r.returncode == 0 and "VAULTS" in r.stdout
    assert env["approver"].asked == []


def test_writes_ask_every_time(env):
    session(env, "op item edit I --vault V password=x; op item edit I --vault V password=y")
    asked = env["approver"].asked
    assert len(asked) == 2 and all(a.action == "write" for a in asked)
    assert all("password=***" in a.command for a in asked)


def test_run_resolves_through_daemon(env):
    r = session(env, 'TOKEN=op://V/I/t op run -- sh -c \'printf "%s" "$TOKEN"\'')
    assert r.returncode == 0, r.stderr
    assert r.stdout == "VALUE[op://V/I/t]"
    assert len(env["approver"].asked) == 1


def test_inject_resolves_only_template_refs(env):
    (env["dir"] / "tpl").write_text("A={{ op://V/I/a }}\nB=op://V/J/b\n")
    r = session(env, "op inject -i tpl")
    assert r.returncode == 0, r.stderr
    assert r.stdout == "A=VALUE[op://V/I/a]\nB=VALUE[op://V/J/b]\n"
    assert len(env["approver"].asked) == 1
    assert env["approver"].asked[0].targets == ["op://V/I/a", "op://V/J/b"]


def test_reason_is_shown(env):
    session(env, "op read op://V/I/a", {"LAPLUS_REASON": "deploy dns"})
    assert env["approver"].asked[0].reason == "deploy dns"


def test_outside_agent_session_uses_real_op(env):
    e = os.environ | {"LAPLUS_STATE_DIR": str(env["dir"]), "LAPLUS_REAL_OP": str(env["dir"] / "op"),
                      "LAPLUS_AGENT_NAMES": "fakeagent",
                      "PYTHONPATH": str(Path(__file__).parents[1] / "src")}
    r = subprocess.run([sys.executable, "-m", "laplus.shim", "read", "op://V/I/a"],
                       capture_output=True, text=True, env=e)
    assert r.stdout == "VALUE[op://V/I/a]"  # straight to (fake) real op
    assert env["approver"].asked == []
