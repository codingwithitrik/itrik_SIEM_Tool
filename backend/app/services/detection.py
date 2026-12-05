"""Detection engine. Rules live in the detection_rules table (built-in rules
are seeded on startup, admins can add their own). Each rule is declarative,
so creating one never runs user-supplied code.

Rule types
  match           alert on every event that matches event_type / message_contains
  threshold       N matching events per group (src_ip, username or host) within a window
  distinct_count  N distinct values of a field (e.g. dest_port) per group within a window

Every alert carries the rule's MITRE ATT&CK tactic and technique.
"""
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.event import Event, utcnow
from app.models.rule import DetectionRule

DEDUP_MINUTES = 10

ACTIVE_STATUSES = ("open", "investigating")


def as_aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _recent_duplicate(db: Session, org_id: uuid.UUID, rule_id: str, entity: str) -> bool:
    cutoff = utcnow() - timedelta(minutes=DEDUP_MINUTES)
    found = db.query(Alert.id).filter(
        Alert.organization_id == org_id,
        Alert.rule_id == rule_id,
        Alert.entity == entity,
        Alert.status.in_(ACTIVE_STATUSES),
        Alert.created_at >= cutoff,
    ).first()
    return found is not None


def _create_alert(
    db: Session, org_id: uuid.UUID, rule: DetectionRule,
    description: str, severity: str, entity: str, event_count: int,
) -> Alert | None:
    if _recent_duplicate(db, org_id, rule.rule_key, entity):
        return None

    alert = Alert(
        organization_id=org_id,
        rule_id=rule.rule_key,
        title=rule.name,
        description=description,
        severity=severity,
        status="open",
        entity=entity,
        event_count=event_count,
        mitre_tactic_id=rule.mitre_tactic_id,
        mitre_tactic=rule.mitre_tactic,
        mitre_technique_id=rule.mitre_technique_id,
        mitre_technique=rule.mitre_technique,
    )
    db.add(alert)
    db.flush()
    return alert


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _matches(rule: DetectionRule, event: Event) -> bool:
    if rule.event_type and event.event_type != rule.event_type:
        return False
    if rule.message_contains and rule.message_contains.lower() not in (event.message or "").lower():
        return False
    return True


def _entity_of(event: Event) -> str:
    return event.username or event.host or event.src_ip or "unknown"


def _eval_match(db, org_id, rule, events) -> list[Alert]:
    created = []
    for event in events:
        if not _matches(rule, event):
            continue
        entity = _entity_of(event)
        alert = _create_alert(
            db, org_id, rule,
            event.message or f"{rule.name}: {entity}",
            rule.severity, entity, 1,
        )
        if alert:
            created.append(alert)
    return created


def _eval_windowed(db, org_id, rule, events) -> list[Alert]:
    group_col = getattr(Event, rule.group_by)

    groups: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if not _matches(rule, event):
            continue
        key = getattr(event, rule.group_by)
        if key:
            groups[key].append(event)

    created = []
    for key, group_events in groups.items():
        newest = max(as_aware(e.timestamp) for e in group_events)
        start = newest - timedelta(seconds=rule.window_seconds)

        filters = [
            Event.organization_id == org_id,
            group_col == key,
            Event.timestamp >= start,
            Event.timestamp <= newest,
        ]
        if rule.event_type:
            filters.append(Event.event_type == rule.event_type)
        if rule.message_contains:
            filters.append(Event.message.ilike(f"%{_like_escape(rule.message_contains)}%", escape="\\"))

        if rule.rule_type == "distinct_count":
            col = getattr(Event, rule.distinct_field)
            filters.append(col.isnot(None))
            count = db.query(func.count(func.distinct(col))).filter(*filters).scalar() or 0
            what = f"{count} different {rule.distinct_field} values"
        else:
            count = db.query(func.count(Event.id)).filter(*filters).scalar() or 0
            what = f"{count} matching events"

        if count >= rule.threshold:
            severity = rule.severity
            if rule.critical_at and count >= rule.critical_at:
                severity = "critical"
            alert = _create_alert(
                db, org_id, rule,
                f"{what} for {rule.group_by} {key} within {rule.window_seconds} seconds.",
                severity, key, count,
            )
            if alert:
                created.append(alert)
    return created


def run_detection(db: Session, org_id: uuid.UUID, events: list[Event]) -> list[Alert]:
    """Evaluate every enabled rule for a batch of freshly flushed events."""
    rules = db.query(DetectionRule).filter(
        DetectionRule.organization_id == org_id,
        DetectionRule.enabled.is_(True),
    ).order_by(DetectionRule.created_at).all()

    created: list[Alert] = []
    for rule in rules:
        if rule.rule_type == "match":
            created.extend(_eval_match(db, org_id, rule, events))
        else:
            created.extend(_eval_windowed(db, org_id, rule, events))
    return created
