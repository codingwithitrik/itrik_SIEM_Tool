import uuid

from sqlalchemy.orm import Session

from app.models.event import Event, utcnow
from app.schemas.event import EventIn
from app.services.detection import as_aware, run_detection


def store_events(db: Session, org_id: uuid.UUID, items: list[EventIn]) -> tuple[int, int]:
    """Save events, run detection, commit. Returns (events, alerts)."""
    rows: list[Event] = []

    for item in items:
        data = item.model_dump(exclude={"timestamp"})
        timestamp = as_aware(item.timestamp) if item.timestamp else utcnow()
        rows.append(Event(organization_id=org_id, timestamp=timestamp, **data))

    db.add_all(rows)
    db.flush()

    alerts = run_detection(db, org_id, rows)
    db.commit()

    return len(rows), len(alerts)
