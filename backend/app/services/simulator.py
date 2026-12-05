"""Generates realistic demo events so the dashboard has something to show.
Uses documentation-only IP ranges (RFC 5737)."""
import random
from datetime import timedelta

from app.models.event import utcnow
from app.schemas.event import EventIn


def build_demo_events() -> list[EventIn]:
    now = utcnow()
    events: list[EventIn] = []

    users = ["alice", "bob", "carol", "dave"]
    hosts = ["web-01", "db-01", "vpn-gw", "hr-laptop-07"]

    # Normal background activity over the last 8 hours.
    for _ in range(60):
        when = now - timedelta(minutes=random.randint(5, 480))
        kind = random.choice(["login_success", "web_access", "file_access"])
        events.append(EventIn(
            timestamp=when,
            source=random.choice(["auth", "web", "fileserver"]),
            event_type=kind,
            severity="low",
            src_ip=f"192.0.2.{random.randint(10, 90)}",
            username=random.choice(users),
            host=random.choice(hosts),
            message=f"Routine {kind.replace('_', ' ')}",
        ))

    # Brute-force burst against "admin".
    for i in range(9):
        events.append(EventIn(
            timestamp=now - timedelta(seconds=90 - i * 8),
            source="auth",
            event_type="failed_login",
            severity="medium",
            src_ip="203.0.113.45",
            username="admin",
            host="vpn-gw",
            dest_port=22,
            message="Failed password for admin",
        ))

    # Port scan.
    for i in range(14):
        events.append(EventIn(
            timestamp=now - timedelta(seconds=50 - i * 3),
            source="firewall",
            event_type="connection_denied",
            severity="low",
            src_ip="198.51.100.23",
            dest_ip="10.0.0.5",
            dest_port=20 + i * 11,
            host="edge-fw",
            message="Connection denied by firewall",
        ))

    events.append(EventIn(
        timestamp=now - timedelta(minutes=4),
        source="auditd",
        event_type="privilege_escalation",
        severity="high",
        username="svc-backup",
        host="db-01",
        message="svc-backup ran sudo /bin/bash",
    ))

    events.append(EventIn(
        timestamp=now - timedelta(minutes=2),
        source="edr",
        event_type="malware_detected",
        severity="critical",
        username="carol",
        host="hr-laptop-07",
        message="EDR quarantined Trojan.GenericKD on hr-laptop-07",
    ))

    return events
