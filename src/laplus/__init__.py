"""laplus: an approval gate between coding agents and the 1Password CLI."""

import os
from pathlib import Path

REAL_OP = os.environ.get("LAPLUS_REAL_OP", "/opt/homebrew/bin/op")
STATE_DIR = Path(os.environ.get("LAPLUS_STATE_DIR", Path.home() / ".laplus"))
SOCKET_PATH = STATE_DIR / "laplus.sock"
AUDIT_PATH = STATE_DIR / "audit.jsonl"
