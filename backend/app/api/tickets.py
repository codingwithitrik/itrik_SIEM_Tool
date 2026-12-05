import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.alert import Alert
from app.models.event import utcnow
from app.models.ticket import Ticket, TicketAlert, TicketComment
from app.models.user import User
from app.schemas.event import Severity
from app.schemas.ticket import (
    Assignee, CommentCreate, CommentOut, LinkAlert, TicketCreate, TicketDetail,
    TicketList, TicketOut, TicketStats, TicketStatus, TicketUpdate,
)
from app.services.audit import record_audit
from app.services.detection import as_aware

router = APIRouter(prefix="/tickets", tags=["Tickets"])

# Time allowed to resolve a ticket, by severity.
SLA_HOURS = {"critical": 4, "high": 24, "medium": 72, "low": 168}
OPEN_STATUSES = ("open", "in_progress", "pending")
FINISHED_STATUSES = ("resolved", "closed")
ALL_STATUSES = ("open", "in_progress", "pending", "resolved", "closed")
SEVERITY_ORDER = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# Any active authenticated user in the organization can create, edit, comment on, and close tickets.
can_write = get_current_user


# ---------------------------------------------------------------- helpers

def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _label(value: str) -> str:
    return value.replace("_", " ")


def _user_names(db: Session, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    rows = db.query(User.id, User.full_name).filter(User.id.in_(ids)).all()
    return {uid: name for uid, name in rows}


def _is_overdue(ticket: Ticket) -> bool:
    if ticket.status not in OPEN_STATUSES:
        return False
    due = ticket.due_at if ticket.due_at.tzinfo else ticket.due_at.replace(tzinfo=utcnow().tzinfo)
    return due < utcnow()


def _out(ticket: Ticket, names: dict, alert_count: int) -> dict:
    return {
        "id": ticket.id,
        "key": ticket.key,
        "number": ticket.number,
        "title": ticket.title,
        "description": ticket.description,
        "severity": ticket.severity,
        "status": ticket.status,
        "assignee_id": ticket.assignee_id,
        "assignee_name": names.get(ticket.assignee_id),
        "created_by_name": names.get(ticket.created_by),
        "created_at": ticket.created_at,
        "updated_at": ticket.updated_at,
        "due_at": ticket.due_at,
        "resolved_at": ticket.resolved_at,
        "overdue": _is_overdue(ticket),
        "alert_count": alert_count,
    }


def _get_ticket(db: Session, org_id: uuid.UUID, ticket_id: uuid.UUID) -> Ticket:
    ticket = db.query(Ticket).filter(
        Ticket.id == ticket_id, Ticket.organization_id == org_id
    ).first()
    if ticket is None:
        raise HTTPException(status_code=404, detail="Ticket not found")
    return ticket


def _log(db: Session, ticket: Ticket, user: User | None, text: str) -> None:
    db.add(TicketComment(
        ticket_id=ticket.id,
        author_id=user.id if user else None,
        kind="system",
        body=text,
    ))


def _detail(db: Session, ticket: Ticket) -> dict:
    alerts = db.query(Alert).join(TicketAlert, TicketAlert.alert_id == Alert.id).filter(
        TicketAlert.ticket_id == ticket.id
    ).order_by(Alert.created_at.desc()).all()

    comments = db.query(TicketComment).filter(
        TicketComment.ticket_id == ticket.id
    ).order_by(TicketComment.created_at, TicketComment.id).all()

    names = _user_names(db, {
        ticket.assignee_id, ticket.created_by, *[c.author_id for c in comments],
    })

    data = _out(ticket, names, len(alerts))
    data["alerts"] = alerts
    data["comments"] = [
        {
            "id": c.id, "kind": c.kind, "body": c.body,
            "author_name": names.get(c.author_id), "created_at": c.created_at,
        }
        for c in comments
    ]
    return data


def _check_assignee(db: Session, org_id: uuid.UUID, assignee_id: uuid.UUID) -> User:
    user = db.query(User).filter(
        User.id == assignee_id,
        User.organization_id == org_id,
        User.is_active.is_(True),
    ).first()
    if user is None:
        raise HTTPException(status_code=422, detail="Assignee must be an active user in your organization")
    return user


def _load_alerts(db: Session, org_id: uuid.UUID, ids: list[uuid.UUID]) -> list[Alert]:
    unique = list(dict.fromkeys(ids))
    alerts = db.query(Alert).filter(Alert.id.in_(unique), Alert.organization_id == org_id).all()
    if len(alerts) != len(unique):
        raise HTTPException(status_code=404, detail="Alert not found")
    return alerts


# -------------------------------------------------------------- endpoints

@router.get("/assignees", response_model=list[Assignee])
def list_assignees(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """People a ticket can be assigned to (all active users in the organization)."""
    return db.query(User).filter(
        User.organization_id == current_user.organization_id,
        User.is_active.is_(True),
    ).order_by(User.full_name).all()


@router.get("/stats", response_model=TicketStats)
def ticket_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Aggregated ticket metrics and chart series across all organization tickets."""
    org_id = current_user.organization_id
    tickets = db.query(Ticket).filter(Ticket.organization_id == org_id).all()
    names = _user_names(db, {t.assignee_id for t in tickets})

    status_counts = {s: 0 for s in ALL_STATUSES}
    severity_counts = {s: 0 for s in SEVERITY_ORDER}
    on_track = 0
    overdue = 0
    completed = 0
    resolution_hours: list[float] = []
    assignee_buckets: dict[str, dict[str, int]] = {}

    now = utcnow()
    today = as_aware(now).date()
    days = [today - timedelta(days=i) for i in range(13, -1, -1)]
    trend_created = {d: 0 for d in days}
    trend_closed = {d: 0 for d in days}

    for t in tickets:
        status_counts[t.status] = status_counts.get(t.status, 0) + 1
        severity_counts[t.severity] = severity_counts.get(t.severity, 0) + 1

        is_finished = t.status in FINISHED_STATUSES
        if is_finished:
            completed += 1
            if t.resolved_at:
                delta_h = (as_aware(t.resolved_at) - as_aware(t.created_at)).total_seconds() / 3600.0
                if delta_h >= 0:
                    resolution_hours.append(delta_h)
        elif _is_overdue(t):
            overdue += 1
        else:
            on_track += 1

        owner = names.get(t.assignee_id) or "Unassigned"
        if owner not in assignee_buckets:
            assignee_buckets[owner] = {"open": 0, "closed": 0, "total": 0}
        assignee_buckets[owner]["total"] += 1
        if is_finished:
            assignee_buckets[owner]["closed"] += 1
        else:
            assignee_buckets[owner]["open"] += 1

        c_date = as_aware(t.created_at).date()
        if c_date in trend_created:
            trend_created[c_date] += 1
        if t.resolved_at:
            r_date = as_aware(t.resolved_at).date()
            if r_date in trend_closed:
                trend_closed[r_date] += 1

    avg_hours = round(sum(resolution_hours) / len(resolution_hours), 1) if resolution_hours else None
    by_assignee = [
        {"name": name, **counts}
        for name, counts in sorted(
            assignee_buckets.items(),
            key=lambda kv: (-kv[1]["total"], kv[0]),
        )[:8]
    ]

    return {
        "totals": {
            "total": len(tickets),
            "open": status_counts["open"],
            "in_progress": status_counts["in_progress"],
            "pending": status_counts["pending"],
            "resolved": status_counts["resolved"],
            "closed": status_counts["closed"],
            "active": status_counts["open"] + status_counts["in_progress"] + status_counts["pending"],
            "overdue": overdue,
            "avg_resolution_hours": avg_hours,
        },
        "by_status": [
            {"status": s, "label": _label(s), "count": status_counts[s]}
            for s in ALL_STATUSES
        ],
        "by_severity": [
            {"severity": s, "count": severity_counts[s]}
            for s in SEVERITY_ORDER
        ],
        "sla_health": [
            {"name": "On track", "count": on_track},
            {"name": "Overdue", "count": overdue},
            {"name": "Completed", "count": completed},
        ],
        "by_assignee": by_assignee,
        "daily_trend": [
            {
                "date": d.isoformat(),
                "label": d.strftime("%b %d"),
                "created": trend_created[d],
                "closed": trend_closed[d],
            }
            for d in days
        ],
    }


@router.get("", response_model=TicketList)
def list_tickets(
    status: TicketStatus | None = None,
    open_only: bool = False,
    severity: Severity | None = None,
    mine: bool = False,
    overdue: bool = False,
    search: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Ticket).filter(Ticket.organization_id == current_user.organization_id)

    if status:
        query = query.filter(Ticket.status == status)
    elif open_only:
        query = query.filter(Ticket.status.in_(OPEN_STATUSES))
    if severity:
        query = query.filter(Ticket.severity == severity)
    if mine:
        query = query.filter(Ticket.assignee_id == current_user.id)
    if overdue:
        query = query.filter(Ticket.status.in_(OPEN_STATUSES), Ticket.due_at < utcnow())
    if search:
        like = f"%{_like_escape(search.strip())}%"
        query = query.filter(Ticket.title.ilike(like, escape="\\"))

    total = query.count()
    tickets = query.order_by(Ticket.number.desc()).offset(offset).limit(limit).all()

    counts = {}
    if tickets:
        counts = dict(db.query(TicketAlert.ticket_id, func.count(TicketAlert.alert_id)).filter(
            TicketAlert.ticket_id.in_([t.id for t in tickets])
        ).group_by(TicketAlert.ticket_id).all())
    names = _user_names(db, {i for t in tickets for i in (t.assignee_id, t.created_by)})

    return {"items": [_out(t, names, counts.get(t.id, 0)) for t in tickets], "total": total}


@router.post("", response_model=TicketDetail, status_code=201)
def create_ticket(
    body: TicketCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(can_write),
):
    org_id = current_user.organization_id
    alerts = _load_alerts(db, org_id, body.alert_ids) if body.alert_ids else []

    if body.assignee_id:
        _check_assignee(db, org_id, body.assignee_id)

    title = body.title
    if not title:
        first = alerts[0]
        title = f"{first.title}: {first.entity}"[:255]
        if len(alerts) > 1:
            title = f"{title} (+{len(alerts) - 1} more)"[:255]

    severity = body.severity or (
        max((a.severity for a in alerts), key=lambda s: SEVERITY_RANK.get(s, 1)) if alerts else "medium"
    )

    description = body.description
    if not description and alerts:
        lines = []
        for a in alerts:
            mitre = f" [{a.mitre_technique_id} {a.mitre_tactic}]" if a.mitre_technique_id else ""
            lines.append(f"- {a.title} on {a.entity}{mitre}: {a.description}")
        description = "Created from alert(s):\n" + "\n".join(lines)

    now = utcnow()
    ticket = None
    for _ in range(3):  # retry if two tickets race for the same number
        number = (db.query(func.max(Ticket.number)).filter(
            Ticket.organization_id == org_id
        ).scalar() or 0) + 1
        ticket = Ticket(
            organization_id=org_id,
            number=number,
            title=title.strip(),
            description=description.strip(),
            severity=severity,
            status="open",
            assignee_id=body.assignee_id,
            created_by=current_user.id,
            created_at=now,
            due_at=now + timedelta(hours=SLA_HOURS[severity]),
        )
        db.add(ticket)
        try:
            db.flush()
            break
        except IntegrityError:
            db.rollback()
            ticket = None
    if ticket is None:
        raise HTTPException(status_code=409, detail="Could not allocate a ticket number, try again")

    _log(db, ticket, current_user, "Ticket created")
    for alert in alerts:
        db.add(TicketAlert(ticket_id=ticket.id, alert_id=alert.id))
        _log(db, ticket, current_user, f"Linked alert: {alert.title} ({alert.entity})")
        if alert.status == "open":
            alert.status = "investigating"
            alert.updated_at = now

    record_audit(
        db,
        organization_id=org_id,
        action="ticket.create",
        category="tickets",
        actor=current_user,
        target_type="ticket",
        target_id=str(ticket.id),
        details=f"Created ticket {ticket.key}: {ticket.title} ({ticket.severity})",
    )
    db.commit()
    db.refresh(ticket)
    return _detail(db, ticket)


@router.get("/{ticket_id}", response_model=TicketDetail)
def get_ticket(
    ticket_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return _detail(db, _get_ticket(db, current_user.organization_id, ticket_id))


@router.patch("/{ticket_id}", response_model=TicketDetail)
def update_ticket(
    ticket_id: uuid.UUID,
    body: TicketUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(can_write),
):
    org_id = current_user.organization_id
    ticket = _get_ticket(db, org_id, ticket_id)
    changes = body.model_dump(exclude_unset=True)

    for field in ("title", "description", "severity", "status"):
        if field in changes and changes[field] is None:
            raise HTTPException(status_code=422, detail=f"{field} cannot be empty")

    if "status" in changes and changes["status"] != ticket.status:
        new = changes["status"]
        _log(db, ticket, current_user, f"Status changed from {_label(ticket.status)} to {_label(new)}")
        ticket.status = new
        ticket.resolved_at = utcnow() if new in FINISHED_STATUSES else None

    if "severity" in changes and changes["severity"] != ticket.severity:
        new = changes["severity"]
        _log(db, ticket, current_user, f"Severity changed from {ticket.severity} to {new}")
        ticket.severity = new
        created = ticket.created_at if ticket.created_at.tzinfo else ticket.created_at.replace(tzinfo=utcnow().tzinfo)
        ticket.due_at = created + timedelta(hours=SLA_HOURS[new])

    if "assignee_id" in changes and changes["assignee_id"] != ticket.assignee_id:
        new_id = changes["assignee_id"]
        if new_id is None:
            _log(db, ticket, current_user, "Unassigned")
        else:
            assignee = _check_assignee(db, org_id, new_id)
            _log(db, ticket, current_user, f"Assigned to {assignee.full_name}")
        ticket.assignee_id = new_id

    if "title" in changes and changes["title"].strip() != ticket.title:
        ticket.title = changes["title"].strip()
        _log(db, ticket, current_user, "Title edited")

    if "description" in changes and changes["description"].strip() != ticket.description:
        ticket.description = changes["description"].strip()
        _log(db, ticket, current_user, "Description edited")

    ticket.updated_at = utcnow()
    audit_action = "ticket.close" if changes.get("status") == "closed" else "ticket.update"
    record_audit(
        db,
        organization_id=org_id,
        action=audit_action,
        category="tickets",
        actor=current_user,
        target_type="ticket",
        target_id=str(ticket.id),
        details=f"Updated {ticket.key} ({', '.join(sorted(changes.keys()))})",
    )
    db.commit()
    db.refresh(ticket)
    return _detail(db, ticket)


@router.post("/{ticket_id}/comments", response_model=CommentOut, status_code=201)
def add_comment(
    ticket_id: uuid.UUID,
    body: CommentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(can_write),
):
    ticket = _get_ticket(db, current_user.organization_id, ticket_id)
    comment = TicketComment(
        ticket_id=ticket.id, author_id=current_user.id, kind="comment", body=body.body.strip()
    )
    db.add(comment)
    ticket.updated_at = utcnow()
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="ticket.comment",
        category="tickets",
        actor=current_user,
        target_type="ticket",
        target_id=str(ticket.id),
        details=f"Commented on {ticket.key}",
    )
    db.commit()
    db.refresh(comment)
    return {
        "id": comment.id, "kind": comment.kind, "body": comment.body,
        "author_name": current_user.full_name, "created_at": comment.created_at,
    }


@router.post("/{ticket_id}/alerts", response_model=TicketDetail)
def link_alert(
    ticket_id: uuid.UUID,
    body: LinkAlert,
    db: Session = Depends(get_db),
    current_user: User = Depends(can_write),
):
    org_id = current_user.organization_id
    ticket = _get_ticket(db, org_id, ticket_id)
    alert = _load_alerts(db, org_id, [body.alert_id])[0]

    already = db.query(TicketAlert).filter(
        TicketAlert.ticket_id == ticket.id, TicketAlert.alert_id == alert.id
    ).first()
    if already:
        raise HTTPException(status_code=409, detail="Alert is already linked to this ticket")

    db.add(TicketAlert(ticket_id=ticket.id, alert_id=alert.id))
    _log(db, ticket, current_user, f"Linked alert: {alert.title} ({alert.entity})")
    if alert.status == "open":
        alert.status = "investigating"
        alert.updated_at = utcnow()
    ticket.updated_at = utcnow()
    record_audit(
        db,
        organization_id=org_id,
        action="ticket.alert_link",
        category="tickets",
        actor=current_user,
        target_type="ticket",
        target_id=str(ticket.id),
        details=f"Linked alert '{alert.title}' to {ticket.key}",
    )
    db.commit()
    return _detail(db, ticket)


@router.delete("/{ticket_id}/alerts/{alert_id}", response_model=TicketDetail)
def unlink_alert(
    ticket_id: uuid.UUID,
    alert_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(can_write),
):
    ticket = _get_ticket(db, current_user.organization_id, ticket_id)
    link = db.query(TicketAlert).filter(
        TicketAlert.ticket_id == ticket.id, TicketAlert.alert_id == alert_id
    ).first()
    if link is None:
        raise HTTPException(status_code=404, detail="Alert is not linked to this ticket")

    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    db.delete(link)
    _log(db, ticket, current_user, f"Unlinked alert: {alert.title} ({alert.entity})" if alert else "Unlinked an alert")
    ticket.updated_at = utcnow()
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="ticket.alert_unlink",
        category="tickets",
        actor=current_user,
        target_type="ticket",
        target_id=str(ticket.id),
        details=f"Unlinked alert from {ticket.key}",
    )
    db.commit()
    return _detail(db, ticket)
