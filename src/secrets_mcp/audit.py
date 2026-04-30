import json
import os
from datetime import datetime, timezone
from pathlib import Path

from secrets_mcp.store import _store_dir


def _audit_path() -> Path:
    return _store_dir() / "access.log"


def log_access(
    tool: str,
    secret_name: str,
    argv0: str | None = None,
    path: Path | None = None,
) -> None:
    p = path or _audit_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "secret": secret_name,
        "argv0": argv0,
        "pid": os.getppid(),
    }
    with open(p, "a") as f:
        f.write(json.dumps(entry) + "\n")


def read_log(path: Path | None = None) -> list[dict]:
    p = path or _audit_path()
    if not p.exists():
        return []
    entries = []
    with open(p) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return entries
