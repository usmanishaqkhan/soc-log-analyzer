"""Rule-based detection over parsed auth events.

Every rule is a transparent threshold an analyst can tune and explain —
deliberately no black-box scoring.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .parser import AuthEvent


@dataclass
class Finding:
    kind: str
    severity: str  # low | medium | high | critical
    ip: str
    summary: str
    count: int
    users: list[str] = field(default_factory=list)


@dataclass
class DetectorConfig:
    brute_force_threshold: int = 5      # failures per IP ...
    window_minutes: int = 10            # ... within this window
    stuffing_user_threshold: int = 4    # distinct users failed from one IP
    spike_multiplier: float = 3.0       # window failures vs. average window


def _max_in_window(timestamps, window: timedelta) -> int:
    """Largest number of timestamps inside any sliding window."""
    best = left = 0
    for right, ts in enumerate(timestamps):
        while ts - timestamps[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def detect(events: list[AuthEvent], config: DetectorConfig | None = None) -> list[Finding]:
    cfg = config or DetectorConfig()
    window = timedelta(minutes=cfg.window_minutes)
    failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    successes_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        (successes_by_ip if e.success else failures_by_ip)[e.ip].append(e)

    findings: list[Finding] = []

    for ip, fails in failures_by_ip.items():
        users = sorted({e.user for e in fails})
        peak = _max_in_window([e.timestamp for e in fails], window)

        if peak >= cfg.brute_force_threshold:
            findings.append(Finding(
                "brute_force", "high", ip,
                f"{peak} failed logins within {cfg.window_minutes} minutes "
                f"({len(fails)} total) targeting {', '.join(users)}",
                peak, users,
            ))
        if len(users) >= cfg.stuffing_user_threshold:
            findings.append(Finding(
                "credential_stuffing", "high", ip,
                f"Failed logins against {len(users)} distinct usernames "
                f"({', '.join(users)}) — possible credential stuffing",
                len(fails), users,
            ))
        # Success shortly after a burst of failures: review first.
        for ok in successes_by_ip.get(ip, []):
            recent = [f for f in fails if timedelta(0) <= ok.timestamp - f.timestamp <= window]
            if len(recent) >= cfg.brute_force_threshold:
                findings.append(Finding(
                    "success_after_failures", "critical", ip,
                    f"Successful login as '{ok.user}' at {ok.timestamp.isoformat()} "
                    f"after {len(recent)} failures in the preceding "
                    f"{cfg.window_minutes} minutes — verify with the user",
                    len(recent), [ok.user],
                ))
                break

    findings.extend(_spike_findings(events, cfg))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f.severity], -f.count))
    return findings


def _spike_findings(events: list[AuthEvent], cfg: DetectorConfig) -> list[Finding]:
    fails = [e for e in events if not e.success]
    if len(fails) < 10:
        return []
    span_minutes = max(
        (fails[-1].timestamp - fails[0].timestamp).total_seconds() / 60, 1.0
    )
    windows = max(span_minutes / cfg.window_minutes, 1.0)
    average = len(fails) / windows
    peak = _max_in_window(
        [e.timestamp for e in fails], timedelta(minutes=cfg.window_minutes)
    )
    if average > 0 and peak >= max(cfg.spike_multiplier * average, 10):
        return [Finding(
            "failed_login_spike", "medium", "-",
            f"{peak} failures in the busiest {cfg.window_minutes}-minute window "
            f"vs. an average of {average:.1f} per window",
            peak,
        )]
    return []


def suspicious_ips(events: list[AuthEvent], limit: int = 10) -> list[dict]:
    """Rank IPs by failures and distinct users targeted."""
    stats: dict[str, dict] = {}
    for e in events:
        s = stats.setdefault(e.ip, {"ip": e.ip, "failures": 0, "successes": 0, "users": set()})
        s["successes" if e.success else "failures"] += 1
        if not e.success:
            s["users"].add(e.user)
    ranked = sorted(
        stats.values(),
        key=lambda s: (s["failures"], len(s["users"])),
        reverse=True,
    )
    return [
        {**s, "users": sorted(s["users"])}
        for s in ranked[:limit] if s["failures"] > 0
    ]
