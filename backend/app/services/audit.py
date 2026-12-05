"""Helper to record structured audit log entries."""
import uuid
from sqlalchemy.orm import Session

from app.models.audit import AuditLog
from app.models.user import User


def record_audit(
    db: Session,
    *,
    organization_id: uuid.UUID,
    action: str,
    category: str,
    details: str = "",
    actor: User | None = None,
    actor_email: str | None = None,
    actor_name: str | None = None,
    actor_role: str | None = None,
    status: str = "success",
    target_type: str | None = None,
    target_id: str | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        organization_id=organization_id,
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else (actor_email or "system"),
        actor_name=actor.full_name if actor else (actor_name or "System"),
        actor_role=actor.role if actor else (actor_role or "system"),
        action=action,
        category=category,
        status=status,
        target_type=target_type,
        target_id=target_id,
        details=details,
        ip_address=ip_address,
    )
    db.add(entry)
    return entry
