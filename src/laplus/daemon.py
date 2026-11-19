"""laplus daemon: holds one 1Password CLI authorization and runs `op` for agents,
asking the owner once per (agent session, item) for reads and every time for
writes.

1Password ties a CLI authorization to the process session `op` runs in; with no
tty every agent tool call is a new session and a new Touch ID prompt. This
daemon is one long-lived session, so the app authorizes it once, and the
per-session, per-item decisions are made here instead.
"""

import argparse
import base64
import json
import os
import socket
import socketserver
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import AUDIT_PATH, REAL_OP, SOCKET_PATH, policy, procs
from .approve import Approver, Request, TouchIDApprover

GRANT_TTL = int(os.environ.get("LAPLUS_GRANT_TTL", str(12 * 3600)))
KEEPALIVE = int(os.environ.get("LAPLUS_KEEPALIVE", "480"))
OP_TIMEOUT = int(os.environ.get("LAPLUS_OP_TIMEOUT", "180"))
PASS_ENV = {"OP_ACCOUNT", "OP_FORMAT", "OP_ISO_TIMESTAMPS", "OP_CACHE", "OP_CONFIG_DIR"}
SOL_LOCAL, LOCAL_PEERPID = 0, 0x002  # <sys/un.h> on macOS


@dataclass
class Grants:
    session: procs.Session
    items: dict[policy.ItemKey, float] = field(default_factory=dict)


class Gate:
    def __init__(self, approver: Approver, real_op: str = REAL_OP, audit_path: Path = AUDIT_PATH,
                 agent_names: frozenset[str] | None = None):
        self.approver = approver
        self.real_op = real_op
        self.audit_path = audit_path
        self.agent_names = agent_names
        self.grants: dict[str, Grants] = {}
        self.lock = threading.Lock()  # grants
        self.ask_lock = threading.Lock()  # one prompt at a time
        self.last_op = 0.0

    # --- grants -------------------------------------------------------------
    def _missing(self, s: procs.Session, items: list[policy.ItemKey]) -> list[policy.ItemKey]:
        now = time.time()
        with self.lock:
            g = self.grants.get(s.key)
            have = {k for k, t in g.items.items() if now - t < GRANT_TTL} if g else set()
        return [k for k in dict.fromkeys(items) if k not in have]

    def _grant(self, s: procs.Session, items: list[policy.ItemKey]) -> None:
        now = time.time()
        with self.lock:
            g = self.grants.setdefault(s.key, Grants(s))
            for k in items:
                g.items[k] = now

    def prune(self) -> None:
        with self.lock:
            for key, g in list(self.grants.items()):
                if not procs.alive(g.session):
                    del self.grants[key]

    # --- approval -----------------------------------------------------------
    def _approve(self, s: procs.Session, action: str, items: list[policy.ItemKey], targets: list[str],
                 cwd: str, reason: str, command: str) -> tuple[bool, str]:
        """Ask unless already granted. Writes always ask and are never cached."""
        with self.ask_lock:
            missing = items
            if action == "read":
                missing = self._missing(s, items)
                if not missing:
                    return True, "granted earlier"
                if len(targets) != len(items):
                    targets = [_show(k) for k in missing]
                else:
                    targets = [t for k, t in zip(items, targets) if k in missing]
            info = procs.session_info(s)
            where = Path(info.get("cwd", cwd)).name or cwd
            label = f"{where} · {info.get('session_id', str(s.pid))[:8]}"
            ans = self.approver.ask(Request(action, targets, label, cwd, reason, command))
            if ans.ok and action == "read":
                self._grant(s, missing)
            return ans.ok, ans.why

    # --- running op -----------------------------------------------------------
    def _env(self, caller_env: dict[str, str]) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env.update({k: v for k, v in caller_env.items() if k in PASS_ENV})
        return env

    def run_op(self, argv: list[str], cwd: str, stdin: bytes | None, caller_env: dict[str, str]):
        self.last_op = time.time()
        try:
            return subprocess.run([self.real_op, *argv], cwd=cwd if os.path.isdir(cwd) else None,
                                  input=stdin or b"", capture_output=True, env=self._env(caller_env),
                                  timeout=OP_TIMEOUT)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(argv, 124, b"", b"laplus: op timed out (1Password locked or waiting for approval?)\n")

    def read_refs(self, refs: list[str], cwd: str, caller_env: dict[str, str]) -> tuple[dict[str, str], str]:
        values: dict[str, str] = {}
        for r in refs:
            res = self.run_op(["read", "--no-newline", r], cwd, None, caller_env)
            if res.returncode != 0:
                return {}, f"op read {r} failed: {res.stderr.decode(errors='replace').strip()}"
            values[r] = res.stdout.decode()
        return values, ""

    # --- requests -----------------------------------------------------------
    def handle(self, req: dict, peer_pid: int) -> dict:
        s = procs.find_session(peer_pid, self.agent_names)
        if s is None:
            return _err(126, "laplus: caller is not inside an agent session; use op directly")
        cwd = req.get("cwd", "/")
        reason = req.get("reason", "")
        env = req.get("env", {})
        entry = {"ts": time.time(), "session": s.key, "cwd": cwd, "type": req.get("type")}
        try:
            out = self._dispatch(req, s, cwd, reason, env, entry)
        except Exception as e:  # never leave the client hanging
            out = _err(1, f"laplus: internal error: {e}")
        entry["rc"] = out.get("rc")
        self._audit(entry)
        return out

    def _dispatch(self, req, s, cwd, reason, env, entry) -> dict:
        if req.get("type") == "resolve":  # op run in the shim
            refs = req.get("refs", [])
            keys = [policy.ref_item(r) for r in refs]
            if None in keys:
                bad = [r for r, k in zip(refs, keys) if k is None]
                return _err(1, f"laplus: not plain op:// references: {bad}")
            entry.update(kind="resolve", items=[list(k) for k in keys])
            ok, why = self._approve(s, "read", keys, refs, cwd, reason, req.get("command", "op run"))
            entry["approved"] = ok
            if not ok:
                return _err(1, f"laplus: denied: {why}")
            values, err = self.read_refs(refs, cwd, env)
            return _err(1, err) if err else {"rc": 0, "values": values}

        argv = req.get("argv", [])
        d = policy.classify(argv)
        entry.update(kind=d.kind, items=[list(k) for k in d.items],
                     command=d.label if d.kind == "write" else " ".join(argv)[:300])
        command = "op " + " ".join(policy.mask_assignments(argv))
        stdin = base64.b64decode(req["stdin"]) if req.get("stdin") else None

        if d.kind == "deny":
            return _err(1, f"laplus: refused: {d.why}")
        if d.kind == "meta":
            return _done(self.run_op(argv, cwd, stdin, env))
        if d.kind == "inject":
            return self._inject(d, s, cwd, reason, env, stdin, command, entry)
        action = "read" if d.kind == "read" else "write"
        targets = [d.label] if d.label else [_show(k) for k in d.items]
        ok, why = self._approve(s, action, list(d.items), targets, cwd, reason, command)
        entry["approved"] = ok
        if not ok:
            return _err(1, f"laplus: denied: {why}")
        return _done(self.run_op(argv, cwd, stdin, env))

    def _inject(self, d, s, cwd, reason, env, stdin, command, entry) -> dict:
        """op inject, done here: only the approved references are ever resolved."""
        if d.in_file:
            path = Path(cwd, d.in_file)
            try:
                text = path.read_text()
            except OSError as e:
                return _err(1, f"laplus: cannot read template: {e}")
        else:
            text = (stdin or b"").decode()
        refs = policy.template_refs(text)
        keys = [policy.ref_item(r) for r in refs]
        if None in keys:
            bad = [r for r, k in zip(refs, keys) if k is None]
            return _err(1, f"laplus: template has references laplus will not resolve: {bad}")
        entry["items"] = [list(k) for k in keys]
        if refs:
            ok, why = self._approve(s, "read", keys, refs, cwd, reason, command)
            entry["approved"] = ok
            if not ok:
                return _err(1, f"laplus: denied: {why}")
        values, err = self.read_refs(refs, cwd, env)
        if err:
            return _err(1, err)
        rendered = policy.render_template(text, values)
        if d.out_file:
            out = Path(cwd, d.out_file)
            if out.exists() and not d.extra.get("force"):
                return _err(1, f"laplus: {out} exists (use --force)")
            mode = int(d.extra.get("file_mode") or "0600", 8)
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(fd, "w") as f:
                f.write(rendered)
            os.chmod(out, mode)
            return {"rc": 0, "stdout": "", "stderr": ""}
        return {"rc": 0, "stdout": _b64(rendered.encode()), "stderr": ""}

    def _audit(self, entry: dict) -> None:
        try:
            self.audit_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def keepalive_loop(self) -> None:
        """Keep the app authorization from idling out (10 min) while in use."""
        while KEEPALIVE > 0:
            time.sleep(KEEPALIVE)
            self.prune()
            if self.grants and time.time() - self.last_op < GRANT_TTL:
                subprocess.run([self.real_op, "whoami"], capture_output=True, env=self._env({}),
                               timeout=60)


def _show(k: policy.ItemKey) -> str:
    return f"op://{k[0] or '*'}/{k[1]}"


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _err(rc: int, msg: str) -> dict:
    return {"rc": rc, "stdout": "", "stderr": _b64((msg + "\n").encode())}


def _done(r: subprocess.CompletedProcess) -> dict:
    return {"rc": r.returncode, "stdout": _b64(r.stdout), "stderr": _b64(r.stderr)}


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path: Path, gate: Gate):
        self.gate = gate
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        super().__init__(str(path), Handler)
        os.chmod(path, 0o600)


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        try:
            pid = self.request.getsockopt(SOL_LOCAL, LOCAL_PEERPID)
        except OSError:  # peer already gone (e.g. `laplus status` probing)
            return
        line = self.rfile.readline()
        if not line:
            return
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            resp = _err(2, "laplus: bad request")
        else:
            resp = self.server.gate.handle(req, pid)  # type: ignore[attr-defined]
        self.wfile.write((json.dumps(resp) + "\n").encode())


def serve(path: Path = SOCKET_PATH, approver: Approver | None = None) -> None:
    gate = Gate(approver or TouchIDApprover())
    srv = Server(path, gate)
    threading.Thread(target=gate.keepalive_loop, daemon=True).start()
    print(f"laplus: listening on {path}", file=sys.stderr, flush=True)
    srv.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser(prog="laplus")
    ap.add_argument("command", choices=["serve", "status", "revoke"], nargs="?", default="serve")
    a = ap.parse_args()
    if a.command == "serve":
        if os.getsid(0) != os.getpid():
            try:
                os.setsid()
            except PermissionError:
                pass
        serve()
    elif a.command == "status":
        print("socket:", SOCKET_PATH, "exists" if SOCKET_PATH.exists() else "missing")
        try:
            with socket.socket(socket.AF_UNIX) as c:
                c.connect(str(SOCKET_PATH))
            print("daemon: running")
        except OSError as e:
            print("daemon: not reachable:", e)
    elif a.command == "revoke":
        print("restart the daemon to drop all grants: launchctl kickstart -k gui/$(id -u)/local.laplus")


if __name__ == "__main__":
    main()
