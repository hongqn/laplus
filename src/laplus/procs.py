"""Process ancestry: which agent session a process belongs to.

An agent session is the nearest ancestor (or the process itself) whose
executable basename is an agent name, identified by pid plus start time so a
reused pid is a different session. Parentage is kept by the kernel, so a
process cannot place itself under another session after the fact.
"""

import os
import subprocess
from dataclasses import dataclass

DEFAULT_AGENT_NAMES = frozenset({"claude"})


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    start: str  # ps lstart, e.g. "Thu Nov 19 15:25:07 2026"
    exe: str


@dataclass(frozen=True)
class Session:
    pid: int
    start: str
    exe: str

    @property
    def key(self) -> str:
        return f"{self.pid}@{self.start}"


def snapshot() -> dict[int, Proc]:
    out = subprocess.run(
        ["/bin/ps", "-A", "-o", "pid=,ppid=,lstart=,comm="],
        capture_output=True, text=True, check=True,
    ).stdout
    procs: dict[int, Proc] = {}
    for line in out.splitlines():
        parts = line.split(None, 7)
        if len(parts) < 8:
            continue
        pid, ppid = int(parts[0]), int(parts[1])
        procs[pid] = Proc(pid, ppid, " ".join(parts[2:7]), parts[7])
    return procs


def chain(pid: int, procs: dict[int, Proc] | None = None) -> list[Proc]:
    """The process and its ancestors, nearest first."""
    procs = procs if procs is not None else snapshot()
    out: list[Proc] = []
    seen: set[int] = set()
    while pid in procs and pid not in seen and pid > 1:
        seen.add(pid)
        p = procs[pid]
        out.append(p)
        pid = p.ppid
    return out


def agent_names() -> frozenset[str]:
    extra = os.environ.get("LAPLUS_AGENT_NAMES")
    return frozenset(extra.split(",")) if extra else DEFAULT_AGENT_NAMES


def find_session(pid: int, names: frozenset[str] | None = None,
                 procs: dict[int, Proc] | None = None) -> Session | None:
    names = names if names is not None else agent_names()
    for p in chain(pid, procs):
        if os.path.basename(p.exe) in names:
            return Session(p.pid, p.start, p.exe)
    return None


def alive(s: Session) -> bool:
    try:
        out = subprocess.run(["/bin/ps", "-o", "lstart=", "-p", str(s.pid)],
                             capture_output=True, text=True).stdout.split()
    except OSError:
        return False
    return " ".join(out) == s.start


def session_info(s: Session) -> dict[str, str]:
    """Best-effort description of a session for prompts: cwd and session id."""
    info: dict[str, str] = {}
    try:
        args = subprocess.run(["/bin/ps", "-o", "args=", "-p", str(s.pid)],
                              capture_output=True, text=True, timeout=5).stdout.split()
        if "--session-id" in args:
            info["session_id"] = args[args.index("--session-id") + 1]
        out = subprocess.run(["/usr/sbin/lsof", "-a", "-p", str(s.pid), "-d", "cwd", "-Fn"],
                             capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            if line.startswith("n"):
                info["cwd"] = line[1:]
    except (OSError, subprocess.SubprocessError, IndexError):
        pass
    return info
