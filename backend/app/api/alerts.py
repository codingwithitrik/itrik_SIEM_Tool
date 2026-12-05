import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import WRITE_ROLES, get_current_user, require_roles
from app.core.database import get_db
from app.models.alert import Alert
from app.models.event import utcnow
from app.models.user import User
from app.schemas.alert import AlertCreate, AlertList, AlertOut, AlertStatus, AlertUpdate
from app.schemas.event import Severity
from app.services import mitre
from app.services.audit import record_audit

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.post("", response_model=AlertOut, status_code=201)
def create_alert(
    body: AlertCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITE_ROLES)),
):
    tactic = technique_id = technique = tactic_id = None
    if body.mitre_tactic_id and body.mitre_technique_id:
        tactic_id = body.mitre_tactic_id.strip().upper()
        tactic, technique_id, technique = mitre.resolve(
            tactic_id, body.mitre_technique_id, body.mitre_technique_name
        )

    alert = Alert(
        organization_id=current_user.organization_id,
        rule_id=body.rule_id.strip(),
        title=body.title.strip(),
        description=body.description.strip(),
        severity=body.severity,
        status=body.status,
        entity=body.entity.strip(),
        event_count=body.event_count,
        mitre_tactic_id=tactic_id,
        mitre_tactic=tactic,
        mitre_technique_id=technique_id,
        mitre_technique=technique,
    )
    db.add(alert)
    db.flush()
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="alert.create",
        category="alerts",
        actor=current_user,
        target_type="alert",
        target_id=str(alert.id),
        details=f"Created alert '{alert.title}' ({alert.severity}) for {alert.entity}",
    )
    db.commit()
    db.refresh(alert)
    return alert


@router.get("", response_model=AlertList)
def list_alerts(
    status: AlertStatus | None = None,
    severity: Severity | None = None,
    mitre_tactic_id: str | None = Query(default=None, max_length=10),
    mitre_technique_id: str | None = Query(default=None, max_length=12),
    limit: int = Query(default=100, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Alert).filter(
        Alert.organization_id == current_user.organization_id
    )

    if status:
        query = query.filter(Alert.status == status)
    if severity:
        query = query.filter(Alert.severity == severity)
    if mitre_tactic_id:
        query = query.filter(Alert.mitre_tactic_id == mitre_tactic_id.strip().upper())
    if mitre_technique_id:
        query = query.filter(Alert.mitre_technique_id == mitre_technique_id.strip().upper())

    total = query.count()
    items = query.order_by(Alert.created_at.desc()).limit(limit).all()

    return {"items": items, "total": total}


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: uuid.UUID,
    body: AlertUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITE_ROLES)),
):
    alert = db.query(Alert).filter(
        Alert.id == alert_id,
        Alert.organization_id == current_user.organization_id,
    ).first()

    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    changes = body.model_dump(exclude_unset=True)
    if "status" in changes:
        if changes["status"] is None:
            raise HTTPException(status_code=422, detail="status cannot be empty")
        alert.status = changes["status"]

    mitre_fields = {"mitre_tactic_id", "mitre_technique_id", "mitre_technique_name"}
    if mitre_fields & changes.keys():
        new_tactic = changes.get("mitre_tactic_id", alert.mitre_tactic_id)
        new_tech = changes.get("mitre_technique_id", alert.mitre_technique_id)
        if new_tactic is None and new_tech is None:
            alert.mitre_tactic_id = None
            alert.mitre_tactic = None
            alert.mitre_technique_id = None
            alert.mitre_technique = None
        elif not new_tactic or not new_tech:
            raise HTTPException(
                status_code=422,
                detail="Provide both mitre_tactic_id and mitre_technique_id, or clear both",
            )
        else:
            try:
                tactic, technique_id, technique = mitre.resolve(
                    new_tactic, new_tech, changes.get("mitre_technique_name")
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc))
            alert.mitre_tactic_id = new_tactic.strip().upper()
            alert.mitre_tactic = tactic
            alert.mitre_technique_id = technique_id
            alert.mitre_technique = technique

    alert.updated_at = utcnow()
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="alert.update",
        category="alerts",
        actor=current_user,
        target_type="alert",
        target_id=str(alert.id),
        details=f"Updated alert '{alert.title}' ({', '.join(sorted(changes.keys()))})",
    )
    db.commit()
    db.refresh(alert)

    return alert
