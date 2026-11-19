"""The `op` an agent sees (first on PATH). Inside an agent session it sends the
command to laplus; everywhere else, or if laplus is not running, it runs the real op
unchanged (so 1Password's own prompt applies, as before).

`op run` is handled here: laplus resolves the op:// references (with approval)
and the command is exec'd with the values in its environment. Output masking
that the real `op run` does is not reproduced.
"""

import base64
import json
import os
import socket
import sys
from typing import NoReturn

from . import REAL_OP, SOCKET_PATH, procs


def _exec_real(argv: list[str]) -> NoReturn:
    os.execv(REAL_OP, [REAL_OP, *argv])


def _call(req: dict) -> dict:
    with socket.socket(socket.AF_UNIX) as c:
        c.connect(str(SOCKET_PATH))
        c.sendall((json.dumps(req) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = c.recv(1 << 16)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf)


def _base_req() -> dict:
    return {
        "cwd": os.getcwd(),
        "reason": os.environ.get("LAPLUS_REASON", ""),
        "env": {k: v for k, v in os.environ.items() if k.startswith("OP_")
                and k != "OP_SERVICE_ACCOUNT_TOKEN" and not k.startswith("OP_SESSION")},
    }


def _parse_env_file(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.removeprefix("export ").split("=", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            out[k.strip()] = v
    return out


def _run(argv: list[str]) -> int:
    """op run [--env-file F]... [--no-masking] -- cmd args"""
    if "--" not in argv:
        print("laplus: use `op run [flags] -- command`", file=sys.stderr)
        return 2
    i = argv.index("--")
    flags, cmd = argv[1:i], argv[i + 1 :]
    env = dict(os.environ)
    j = 0
    while j < len(flags):
        f = flags[j]
        if f.startswith("--env-file"):
            path = f.split("=", 1)[1] if "=" in f else flags[j + 1]
            j += 0 if "=" in f else 1
            env.update(_parse_env_file(path))
        elif f in {"--no-masking"}:
            pass
        else:  # --environment and anything else: let the real op handle it
            _exec_real(argv)
        j += 1
    refs = sorted({v for v in env.values() if v.startswith("op://")})
    if refs:
        req = _base_req() | {"type": "resolve", "refs": refs, "command": "op " + " ".join(argv)[:300]}
        resp = _call(req)
        if resp.get("rc") != 0:
            sys.stderr.write(base64.b64decode(resp.get("stderr", "")).decode(errors="replace"))
            return resp.get("rc") or 1
        values = resp["values"]
        env = {k: values.get(v, v) for k, v in env.items()}
    os.execvpe(cmd[0], cmd, env)
    return 127  # not reached


def main() -> None:
    argv = sys.argv[1:]
    if (os.environ.get("OP_SERVICE_ACCOUNT_TOKEN") or os.environ.get("LAPLUS_DISABLE")
            or not SOCKET_PATH.exists() or procs.find_session(os.getpid()) is None):
        _exec_real(argv)

    cmd = [a for a in argv if not a.startswith("-")][:1]
    try:
        if cmd == ["run"]:
            sys.exit(_run(argv))
        req = _base_req() | {"type": "op", "argv": argv}
        if cmd == ["inject"] and "-i" not in argv and not any(a.startswith("--in-file") for a in argv):
            req["stdin"] = base64.b64encode(sys.stdin.buffer.read()).decode()
        resp = _call(req)
    except (ConnectionRefusedError, FileNotFoundError):
        print("laplus: daemon not running; using op directly", file=sys.stderr)
        _exec_real(argv)
    sys.stdout.buffer.write(base64.b64decode(resp.get("stdout", "")))
    sys.stderr.buffer.write(base64.b64decode(resp.get("stderr", "")))
    sys.exit(resp.get("rc", 1))


if __name__ == "__main__":
    main()
