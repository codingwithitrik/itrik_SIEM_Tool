from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api.deps import ADMIN_ROLES, require_roles
from app.core.database import get_db
from app.models.audit import AuditLog
from app.models.event import utcnow
from app.models.user import User
from app.schemas.audit import AuditLogList, AuditStats
from app.services.detection import as_aware

router = APIRouter(prefix="/audit", tags=["Audit Logs"])

admin_only = require_roles(*ADMIN_ROLES)


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("", response_model=AuditLogList)
def list_audit_logs(
    category: str | None = Query(default=None, max_length=50),
    actor_role: str | None = Query(default=None, max_length=50),
    status: str | None = Query(default=None, max_length=20),
    search: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_only),
):
    query = db.query(AuditLog).filter(AuditLog.organization_id == current_user.organization_id)

    if category:
        query = query.filter(AuditLog.category == category)
    if actor_role:
        query = query.filter(AuditLog.actor_role == actor_role)
    if status:
        query = query.filter(AuditLog.status == status)
    if search:
        like = f"%{_like_escape(search.strip())}%"
        query = query.filter(or_(
            AuditLog.actor_name.ilike(like, escape="\\"),
            AuditLog.actor_email.ilike(like, escape="\\"),
            AuditLog.action.ilike(like, escape="\\"),
            AuditLog.details.ilike(like, escape="\\"),
        ))

    total = query.count()
    items = query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).offset(offset).limit(limit).all()
    return {"items": items, "total": total}


@router.get("/stats", response_model=AuditStats)
def audit_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_only),
):
    org_id = current_user.organization_id
    now = utcnow()
    since_24h = now - timedelta(hours=24)

    logs = db.query(AuditLog).filter(AuditLog.organization_id == org_id).all()
    users = db.query(User).filter(User.organization_id == org_id).all()

    logs_24h = 0
    failures_24h = 0
    cat_counts: dict[str, int] = {}
    role_counts: dict[str, int] = {}
    action_counts: dict[str, int] = {}

    today = as_aware(now).date()
    days = [today - timedelta(days=i) for i in range(13, -1, -1)]
    trend_ok = {d: 0 for d in days}
    trend_fail = {d: 0 for d in days}

    since_24h_aware = as_aware(since_24h)
    for log in logs:
        ts = as_aware(log.created_at)
        if ts >= since_24h_aware:
            logs_24h += 1
            if log.status == "failure":
                failures_24h += 1

        cat_counts[log.category] = cat_counts.get(log.category, 0) + 1
        role_counts[log.actor_role] = role_counts.get(log.actor_role, 0) + 1
        action_counts[log.action] = action_counts.get(log.action, 0) + 1

        d = ts.date()
        if d in trend_ok:
            if log.status == "failure":
                trend_fail[d] += 1
            else:
                trend_ok[d] += 1

    user_role_counts: dict[str, int] = {}
    active_users = 0
    for u in users:
        if u.is_active:
            active_users += 1
        user_role_counts[u.role] = user_role_counts.get(u.role, 0) + 1

    return {
        "totals": {
            "total_logs": len(logs),
            "logs_24h": logs_24h,
            "failures_24h": failures_24h,
            "total_users": len(users),
            "active_users": active_users,
        },
        "by_category": [
            {"category": k, "count": v}
            for k, v in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "by_role": [
            {"role": k, "count": v}
            for k, v in sorted(role_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "top_actions": [
            {"action": k, "count": v}
            for k, v in sorted(action_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
        ],
        "users_by_role": [
            {"role": k, "count": v}
            for k, v in sorted(user_role_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "daily_trend": [
            {
                "date": d.isoformat(),
                "label": d.strftime("%b %d"),
                "success": trend_ok[d],
                "failure": trend_fail[d],
            }
            for d in days
        ],
    }
