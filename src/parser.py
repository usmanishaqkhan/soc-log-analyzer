"""Log parsing for the SOC log analyzer.

Supports two line formats:
1. Auth log:  2026-12-30T10:15:00Z 203.0.113.10 alice FAILED
2. Apache/Nginx combined access log lines (401/403 = failed auth signal).

Malformed lines return None and are counted by the caller.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

AUTH_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(?P<user>\S+)\s+"
    r"(?P<result>SUCCESS|FAILED)\s*$"
)

WEB_RE = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(?P<user>\S+)\s+'
    r'\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+'
    r"(?P<status>\d{3})\b"
)


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    ip: str
    user: str
    success: bool
    source: str = "auth"  # "auth" or "web"


def parse_auth_line(line: str) -> AuthEvent | None:
    m = AUTH_RE.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    return AuthEvent(ts, m["ip"], m["user"], m["result"] == "SUCCESS")


def parse_web_line(line: str) -> AuthEvent | None:
    m = WEB_RE.match(line.strip())
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    status = int(m["status"])
    if status not in (200, 401, 403):
        return None  # only auth-relevant responses become events
    user = m["user"] if m["user"] != "-" else "unknown"
    return AuthEvent(ts, m["ip"], user, status == 200, source="web")


def parse_line(line: str) -> AuthEvent | None:
    return parse_auth_line(line) or parse_web_line(line)


def parse_file(path: str | Path) -> tuple[list[AuthEvent], int]:
    """Return (events sorted by time, number of skipped malformed lines)."""
    events: list[AuthEvent] = []
    skipped = 0
    for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        event = parse_line(raw)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    events.sort(key=lambda e: e.timestamp)
    return events, skipped
