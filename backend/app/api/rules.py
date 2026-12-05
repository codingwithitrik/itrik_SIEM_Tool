import re
import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import ADMIN_ROLES, SUPER_ADMIN_ROLES, get_current_user, require_roles
from app.core.database import get_db
from app.models.event import utcnow
from app.models.rule import DetectionRule
from app.models.user import User
from app.schemas.rule import RuleCreate, RuleList, RuleOut, RuleUpdate, _check_shape
from app.services import mitre
from app.services.audit import record_audit

router = APIRouter(prefix="/rules", tags=["Detection Rules"])

# Every enabled rule is evaluated on every ingest batch, so keep the count bounded.
MAX_RULES_PER_ORG = 100

# Super Admin and Admin can create/edit/toggle rules; only Super Admin can delete rules.
admin_only = require_roles(*ADMIN_ROLES)
super_admin_only = require_roles(*SUPER_ADMIN_ROLES)

NULLABLE_ON_UPDATE = {"event_type", "message_contains", "critical_at", "distinct_field", "mitre_technique_name"}


def _slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:80]
    return slug if len(slug) >= 3 else f"rule_{uuid.uuid4().hex[:6]}"


def _get_rule(db: Session, org_id: uuid.UUID, rule_id: uuid.UUID) -> DetectionRule:
    rule = db.query(DetectionRule).filter(
        DetectionRule.id == rule_id,
        DetectionRule.organization_id == org_id,
    ).first()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


@router.get("", response_model=RuleList)
def list_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    items = db.query(DetectionRule).filter(
        DetectionRule.organization_id == current_user.organization_id
    ).order_by(DetectionRule.builtin.desc(), DetectionRule.name).all()
    return {"items": items, "total": len(items)}


@router.get("/mitre")
def mitre_catalog(current_user: User = Depends(get_current_user)):
    """Tactics and techniques for the rule form's pickers."""
    return mitre.catalog()


@router.post("", response_model=RuleOut, status_code=201)
def create_rule(
    body: RuleCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_only),
):
    org_id = current_user.organization_id

    count = db.query(DetectionRule).filter(DetectionRule.organization_id == org_id).count()
    if count >= MAX_RULES_PER_ORG:
        raise HTTPException(status_code=400, detail=f"Rule limit reached ({MAX_RULES_PER_ORG})")

    key = body.rule_key or _slug(body.name)
    if db.query(DetectionRule.id).filter(
        DetectionRule.organization_id == org_id, DetectionRule.rule_key == key
    ).first():
        if body.rule_key:
            raise HTTPException(status_code=409, detail="A rule with this key already exists")
        key = f"{key[:90]}_{uuid.uuid4().hex[:6]}"

    tactic, technique_id, technique = mitre.resolve(
        body.mitre_tactic_id, body.mitre_technique_id, body.mitre_technique_name
    )

    rule = DetectionRule(
        organization_id=org_id,
        rule_key=key,
        name=body.name.strip(),
        description=body.description.strip(),
        rule_type=body.rule_type,
        event_type=body.event_type,
        message_contains=body.message_contains,
        group_by=body.group_by,
        distinct_field=body.distinct_field if body.rule_type == "distinct_count" else None,
        threshold=body.threshold if body.rule_type != "match" else 1,
        window_seconds=body.window_seconds,
        severity=body.severity,
        critical_at=body.critical_at if body.rule_type != "match" else None,
        enabled=body.enabled,
        builtin=False,
        mitre_tactic_id=body.mitre_tactic_id.strip().upper(),
        mitre_tactic=tactic,
        mitre_technique_id=technique_id,
        mitre_technique=technique,
        created_by=current_user.id,
    )
    db.add(rule)
    db.flush()
    record_audit(
        db,
        organization_id=org_id,
        action="rule.create",
        category="rules",
        actor=current_user,
        target_type="rule",
        target_id=str(rule.id),
        details=f"Created rule '{rule.name}' ({rule.mitre_technique_id})",
    )
    db.commit()
    db.refresh(rule)
    return rule


@router.patch("/{rule_id}", response_model=RuleOut)
def update_rule(
    rule_id: uuid.UUID,
    body: RuleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_only),
):
    rule = _get_rule(db, current_user.organization_id, rule_id)
    changes = body.model_dump(exclude_unset=True)

    for field, value in changes.items():
        if value is None and field not in NULLABLE_ON_UPDATE:
            raise HTTPException(status_code=422, detail=f"{field} cannot be empty")

    mitre_fields = {"mitre_tactic_id", "mitre_technique_id", "mitre_technique_name"}
    if mitre_fields & changes.keys():
        try:
            tactic, technique_id, technique = mitre.resolve(
                changes.get("mitre_tactic_id", rule.mitre_tactic_id),
                changes.get("mitre_technique_id", rule.mitre_technique_id),
                changes.get("mitre_technique_name"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        rule.mitre_tactic_id = changes.get("mitre_tactic_id", rule.mitre_tactic_id).strip().upper()
        rule.mitre_tactic = tactic
        rule.mitre_technique_id = technique_id
        rule.mitre_technique = technique

    for field, value in changes.items():
        if field in mitre_fields:
            continue
        setattr(rule, field, value.strip() if isinstance(value, str) else value)

    try:
        _check_shape(rule.rule_type, rule.event_type, rule.message_contains,
                     rule.distinct_field, rule.threshold, rule.critical_at)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))

    rule.updated_at = utcnow()
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="rule.update",
        category="rules",
        actor=current_user,
        target_type="rule",
        target_id=str(rule.id),
        details=f"Updated rule '{rule.name}' ({', '.join(sorted(changes.keys()))})",
    )
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/{rule_id}", status_code=204)
def delete_rule(
    rule_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(super_admin_only),
):
    rule = _get_rule(db, current_user.organization_id, rule_id)
    if rule.builtin:
        raise HTTPException(
            status_code=400,
            detail="Built-in rules cannot be deleted. Disable the rule instead.",
        )
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="rule.delete",
        category="rules",
        actor=current_user,
        target_type="rule",
        target_id=str(rule.id),
        details=f"Deleted rule '{rule.name}'",
    )
    db.delete(rule)
    db.commit()
