from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def truncate_text(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    half = max_chars // 2
    return text[:half] + f"\n... [{len(text) - max_chars} chars truncated] ...\n" + text[-half:]


def stderr_tail(text: str, lines: int = 20) -> str:
    if not text:
        return ""
    return "\n".join(text.strip().splitlines()[-lines:])


def parse_targets(raw: str) -> list[str]:
    targets = []
    for line in raw.replace(",", "\n").splitlines():
        stripped = line.strip()
        if stripped:
            targets.append(stripped)
    return targets


def json_dumps(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"))
