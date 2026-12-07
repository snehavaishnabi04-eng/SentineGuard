"""Rule-based analysis for authentication logs.

Supported input: JSON Lines or CSV with timestamp, username, source_ip, event.
Events should use "failed_login", "successful_login", or "account_locked".
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Iterable


@dataclass
class Alert:
    timestamp: str
    severity: str
    rule: str
    source_ip: str
    username: str
    description: str


def parse_timestamp(value: str) -> datetime:
    value = value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def valid_ip(value: str) -> bool:
    try:
        ip_address(value)
        return True
    except ValueError:
        return False


def analyze_events(
    events: Iterable[dict],
    threshold: int = 5,
    window_minutes: int = 10,
    off_hours_start: int = 0,
    off_hours_end: int = 5,
) -> list[Alert]:
    """Analyze events and return alerts. No network activity is performed."""
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    if not (0 <= off_hours_start <= 23 and 0 <= off_hours_end <= 23):
        raise ValueError("off-hours values must be between 0 and 23")

    normalized = []
    for row_num, event in enumerate(events, start=1):
        try:
            timestamp = parse_timestamp(str(event["timestamp"]))
            username = str(event.get("username", "unknown")).strip() or "unknown"
            source_ip = str(event.get("source_ip", "unknown")).strip()
            kind = str(event["event"]).strip().lower()
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Invalid event at row {row_num}: {exc}") from exc

        if kind not in {"failed_login", "successful_login", "account_locked"}:
            raise ValueError(f"Unsupported event '{kind}' at row {row_num}")
        if source_ip != "unknown" and not valid_ip(source_ip):
            raise ValueError(f"Invalid source_ip '{source_ip}' at row {row_num}")
        normalized.append((timestamp, username, source_ip, kind))

    normalized.sort(key=lambda item: item[0])
    alerts: list[Alert] = []
    failures_by_ip: dict[str, deque] = defaultdict(deque)
    seen_alerts = set()

    for timestamp, username, source_ip, kind in normalized:
        if kind == "failed_login" and source_ip != "unknown":
            queue = failures_by_ip[source_ip]
            cutoff = timestamp.timestamp() - window_minutes * 60
            while queue and queue[0][0] < cutoff:
                queue.popleft()
            queue.append((timestamp.timestamp(), username))
            if len(queue) >= threshold:
                key = ("BRUTE_FORCE", source_ip, int(timestamp.timestamp() // (window_minutes * 60)))
                if key not in seen_alerts:
                    alerts.append(Alert(
                        timestamp.isoformat(), "HIGH", "BRUTE_FORCE",
                        source_ip, username,
                        f"{len(queue)} failed logins from this IP within {window_minutes} minutes."
                    ))
                    seen_alerts.add(key)

        if kind == "successful_login":
            hour = timestamp.hour
            off_hours = (off_hours_start <= hour < off_hours_end) if off_hours_start < off_hours_end else (hour >= off_hours_start or hour < off_hours_end)
            if off_hours:
                alerts.append(Alert(
                    timestamp.isoformat(), "MEDIUM", "OFF_HOURS_LOGIN",
                    source_ip, username,
                    f"Successful login occurred at {timestamp.strftime('%H:%M')} UTC."
                ))

        if kind == "account_locked":
            alerts.append(Alert(
                timestamp.isoformat(), "MEDIUM", "ACCOUNT_LOCKED",
                source_ip, username, "An account-lock event was recorded."
            ))

    return alerts


def alerts_as_dicts(alerts: Iterable[Alert]) -> list[dict]:
    return [asdict(alert) for alert in alerts]
