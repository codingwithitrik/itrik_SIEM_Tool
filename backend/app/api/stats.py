from datetime import timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.alert import Alert
from app.models.event import Event, utcnow
from app.models.user import User
from app.models.rule import DetectionRule
from app.models.ticket import Ticket
from app.schemas.stats import MitreMatrix, MitreOverview, Overview
from app.services import mitre
from app.services.detection import ACTIVE_STATUSES, as_aware

router = APIRouter(prefix="/stats", tags=["Statistics"])

SEVERITY_ORDER = ("critical", "high", "medium", "low")


@router.get("/overview", response_model=Overview)
def overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org = current_user.organization_id
    now = utcnow()
    since = now - timedelta(hours=24)

    total_events = db.query(func.count(Event.id)).filter(
        Event.organization_id == org
    ).scalar() or 0

    events_24h = db.query(func.count(Event.id)).filter(
        Event.organization_id == org,
        Event.timestamp >= since,
    ).scalar() or 0

    active_alerts = db.query(Alert.severity, func.count(Alert.id)).filter(
        Alert.organization_id == org,
        Alert.status.in_(ACTIVE_STATUSES),
    ).group_by(Alert.severity).all()

    severity_counts = {severity: count for severity, count in active_alerts}
    open_alerts = sum(severity_counts.values())

    # Events per hour for the last 24 hours (bucketed in Python so it works
    # on every database).
    this_hour = now.replace(minute=0, second=0, microsecond=0)
    buckets = {this_hour - timedelta(hours=i): 0 for i in range(23, -1, -1)}

    rows = db.query(Event.timestamp).filter(
        Event.organization_id == org,
        Event.timestamp >= since,
    ).limit(100000).all()

    for (timestamp,) in rows:
        key = as_aware(timestamp).replace(minute=0, second=0, microsecond=0)
        if key in buckets:
            buckets[key] += 1

    top = db.query(Event.src_ip, func.count(Event.id)).filter(
        Event.organization_id == org,
        Event.src_ip.isnot(None),
        Event.timestamp >= since,
    ).group_by(Event.src_ip).order_by(func.count(Event.id).desc()).limit(5).all()

    open_ticket_filter = (
        Ticket.organization_id == org,
        Ticket.status.in_(("open", "in_progress", "pending")),
    )
    open_tickets = db.query(func.count(Ticket.id)).filter(*open_ticket_filter).scalar() or 0
    overdue_tickets = db.query(func.count(Ticket.id)).filter(
        *open_ticket_filter, Ticket.due_at < now
    ).scalar() or 0

    return {
        "totals": {
            "open_tickets": open_tickets,
            "overdue_tickets": overdue_tickets,
            "total_events": total_events,
            "events_24h": events_24h,
            "open_alerts": open_alerts,
            "critical_open_alerts": severity_counts.get("critical", 0),
        },
        "alerts_by_severity": [
            {"severity": s, "count": severity_counts.get(s, 0)}
            for s in SEVERITY_ORDER
        ],
        "events_over_time": [
            {"hour": hour.isoformat(), "count": count}
            for hour, count in buckets.items()
        ],
        "top_sources": [
            {"src_ip": ip, "count": count} for ip, count in top
        ],
    }


@router.get("/mitre", response_model=MitreOverview)
def mitre_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """ATT&CK coverage: enabled rules and active alerts per tactic."""
    org = current_user.organization_id

    rule_counts = dict(db.query(DetectionRule.mitre_tactic_id, func.count(DetectionRule.id)).filter(
        DetectionRule.organization_id == org,
        DetectionRule.enabled.is_(True),
    ).group_by(DetectionRule.mitre_tactic_id).all())

    alert_counts = dict(db.query(Alert.mitre_tactic_id, func.count(Alert.id)).filter(
        Alert.organization_id == org,
        Alert.status.in_(ACTIVE_STATUSES),
        Alert.mitre_tactic_id.isnot(None),
    ).group_by(Alert.mitre_tactic_id).all())

    top = db.query(
        Alert.mitre_technique_id, Alert.mitre_technique, Alert.mitre_tactic_id, func.count(Alert.id)
    ).filter(
        Alert.organization_id == org,
        Alert.status.in_(ACTIVE_STATUSES),
        Alert.mitre_technique_id.isnot(None),
    ).group_by(
        Alert.mitre_technique_id, Alert.mitre_technique, Alert.mitre_tactic_id
    ).order_by(func.count(Alert.id).desc()).limit(8).all()

    return {
        "tactics": [
            {
                "tactic_id": tid,
                "tactic": name,
                "rules": rule_counts.get(tid, 0),
                "alerts": alert_counts.get(tid, 0),
            }
            for tid, name in mitre.TACTICS
        ],
        "top_techniques": [
            {"technique_id": t_id, "technique": t_name, "tactic_id": ta_id, "alerts": n}
            for t_id, t_name, ta_id, n in top
        ],
    }


@router.get("/mitre/matrix", response_model=MitreMatrix)
def mitre_matrix(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Full ATT&CK matrix: all 14 tactics with technique-level rule and alert counts."""
    org = current_user.organization_id

    rule_rows = db.query(
        DetectionRule.mitre_tactic_id,
        DetectionRule.mitre_technique_id,
        DetectionRule.mitre_technique,
        func.count(DetectionRule.id),
    ).filter(
        DetectionRule.organization_id == org,
        DetectionRule.enabled.is_(True),
    ).group_by(
        DetectionRule.mitre_tactic_id,
        DetectionRule.mitre_technique_id,
        DetectionRule.mitre_technique,
    ).all()

    alert_rows = db.query(
        Alert.mitre_tactic_id,
        Alert.mitre_technique_id,
        Alert.mitre_technique,
        func.count(Alert.id),
    ).filter(
        Alert.organization_id == org,
        Alert.status.in_(ACTIVE_STATUSES),
        Alert.mitre_tactic_id.isnot(None),
        Alert.mitre_technique_id.isnot(None),
    ).group_by(
        Alert.mitre_tactic_id,
        Alert.mitre_technique_id,
        Alert.mitre_technique,
    ).all()

    rule_counts: dict[tuple[str, str], int] = {}
    alert_counts: dict[tuple[str, str], int] = {}
    custom_names: dict[tuple[str, str], str] = {}

    for ta_id, te_id, te_name, cnt in rule_rows:
        key = (ta_id, te_id)
        rule_counts[key] = rule_counts.get(key, 0) + cnt
        if te_id not in mitre.TECHNIQUES and te_name:
            custom_names[key] = te_name

    for ta_id, te_id, te_name, cnt in alert_rows:
        key = (ta_id, te_id)
        alert_counts[key] = alert_counts.get(key, 0) + cnt
        if te_id not in mitre.TECHNIQUES and te_name:
            custom_names.setdefault(key, te_name)

    tactic_techs: dict[str, list[dict]] = {tid: [] for tid, _ in mitre.TACTICS}
    seen: set[tuple[str, str]] = set()

    for te_id, (te_name, tactics) in mitre.TECHNIQUES.items():
        for ta_id in tactics:
            if ta_id not in tactic_techs:
                continue
            key = (ta_id, te_id)
            seen.add(key)
            tactic_techs[ta_id].append({
                "technique_id": te_id,
                "technique": te_name,
                "rules": rule_counts.get(key, 0),
                "alerts": alert_counts.get(key, 0),
                "custom": False,
            })

    for key, te_name in custom_names.items():
        ta_id, te_id = key
        if key in seen or ta_id not in tactic_techs:
            continue
        tactic_techs[ta_id].append({
            "technique_id": te_id,
            "technique": te_name,
            "rules": rule_counts.get(key, 0),
            "alerts": alert_counts.get(key, 0),
            "custom": True,
        })

    result = []
    for ta_id, ta_name in mitre.TACTICS:
        techs = sorted(
            tactic_techs[ta_id],
            key=lambda x: (-x["alerts"], -x["rules"], x["technique_id"]),
        )
        t_rules = sum(cnt for (r_ta, _), cnt in rule_counts.items() if r_ta == ta_id)
        t_alerts = sum(cnt for (a_ta, _), cnt in alert_counts.items() if a_ta == ta_id)
        result.append({
            "tactic_id": ta_id,
            "tactic": ta_name,
            "rules": t_rules,
            "alerts": t_alerts,
            "techniques": techs,
        })

    return {"tactics": result}
