"""Asking the owner. At the Mac: a Touch ID prompt that says what is asked.
Away from the Mac (screen locked): the phone, via psycommux (not yet built;
until then such requests are refused with a hint)."""

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

TOUCHID = Path(os.environ.get("LAPLUS_TOUCHID", Path.home() / ".local/laplus/bin/laplus-touchid"))
TOUCHID_TIMEOUT = int(os.environ.get("LAPLUS_TOUCHID_TIMEOUT", "90"))


@dataclass(frozen=True)
class Request:
    action: str  # "read" or "write"
    targets: list[str]  # human-readable items / command
    session: str  # e.g. "misc · 5c76821b"
    cwd: str
    reason: str
    command: str


@dataclass(frozen=True)
class Answer:
    ok: bool
    why: str = ""


class Approver(Protocol):
    def ask(self, req: Request) -> Answer: ...


def screen_locked() -> bool:
    try:
        out = subprocess.run(["/usr/sbin/ioreg", "-n", "Root", "-d1", "-a"],
                             capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    i = out.find("CGSSessionScreenIsLocked")
    return i >= 0 and "<true/>" in out[i : i + 80]


def prompt_text(req: Request, limit: int = 600) -> str:
    verb = "读取" if req.action == "read" else "修改"
    lines = [f"让 Claude 会话{verb} 1Password：", *[f"• {t}" for t in req.targets]]
    lines.append(f"会话：{req.session}")
    if req.reason:
        lines.append(f"理由：{req.reason}")
    lines.append(f"命令：{req.command}")
    text = "\n".join(lines)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class TouchIDApprover:
    def ask(self, req: Request) -> Answer:
        if screen_locked():
            return Answer(False, "the owner is away (screen locked) and phone approval is not set up yet")
        if not TOUCHID.exists():
            return Answer(False, f"Touch ID helper missing: {TOUCHID}")
        try:
            r = subprocess.run([str(TOUCHID), prompt_text(req)], capture_output=True, text=True,
                               timeout=TOUCHID_TIMEOUT)
        except subprocess.TimeoutExpired:
            return Answer(False, f"no answer within {TOUCHID_TIMEOUT}s")
        if r.returncode == 0:
            return Answer(True)
        return Answer(False, (r.stdout + r.stderr).strip() or "denied")
