import secrets

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api.deps import SUPER_ADMIN_ROLES, WRITE_ROLES, get_current_user, require_roles
from app.core.config import settings
from app.core.database import get_db
from app.models.event import Event
from app.models.organization import Organization
from app.models.user import User
from app.schemas.event import (
    EventBatch,
    EventList,
    IngestResult,
    Severity,
)
from app.services.audit import record_audit
from app.services.events import store_events
from app.services.simulator import build_demo_events

router = APIRouter(prefix="/events", tags=["Events"])
ingest_router = APIRouter(tags=["Ingestion"])


@router.get("", response_model=EventList)
def list_events(
    severity: Severity | None = None,
    search: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Event).filter(
        Event.organization_id == current_user.organization_id
    )

    if severity:
        query = query.filter(Event.severity == severity)

    if search:
        like = f"%{search.strip()}%"
        query = query.filter(or_(
            Event.message.ilike(like),
            Event.src_ip.ilike(like),
            Event.username.ilike(like),
            Event.event_type.ilike(like),
            Event.host.ilike(like),
        ))

    total = query.count()
    items = query.order_by(Event.timestamp.desc()).offset(offset).limit(limit).all()

    return {"items": items, "total": total}


@router.post("", response_model=IngestResult, status_code=201)
def create_events(
    batch: EventBatch,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITE_ROLES)),
):
    accepted, alerts = store_events(db, current_user.organization_id, batch.events)
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="events.ingest",
        category="events",
        actor=current_user,
        target_type="event_batch",
        details=f"Ingested {accepted} events ({alerts} alerts raised)",
    )
    db.commit()
    return {"accepted": accepted, "alerts_created": alerts}


@router.post("/simulate", response_model=IngestResult, status_code=201)
def simulate_events(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*SUPER_ADMIN_ROLES)),
):
    accepted, alerts = store_events(
        db, current_user.organization_id, build_demo_events()
    )
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="events.simulate",
        category="events",
        actor=current_user,
        target_type="event_batch",
        details=f"Loaded demo dataset ({accepted} events, {alerts} alerts)",
    )
    db.commit()
    return {"accepted": accepted, "alerts_created": alerts}


@ingest_router.post("/ingest", response_model=IngestResult, status_code=201)
def ingest_with_api_key(
    batch: EventBatch,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
):
    """Endpoint for log shippers. Authenticated with the X-API-Key header."""

    if not settings.INGEST_API_KEY:
        raise HTTPException(status_code=503, detail="Ingest endpoint is disabled")

    if not x_api_key or not secrets.compare_digest(x_api_key, settings.INGEST_API_KEY):
        raise HTTPException(status_code=401, detail="Invalid API key")

    organization = db.query(Organization).order_by(Organization.created_at).first()
    if organization is None:
        raise HTTPException(status_code=503, detail="No organization configured")

    accepted, alerts = store_events(db, organization.id, batch.events)
    return {"accepted": accepted, "alerts_created": alerts}
