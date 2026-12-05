from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password

from app.models.alert import Alert
from app.models.organization import Organization
from app.models.rule import DetectionRule
from app.models.user import User
from app.services import mitre
from app.services.builtin_rules import BUILTIN_RULES


def bootstrap_admin(db: Session) -> None:
    """Create the first organization and admin user if missing."""

    organization = db.query(Organization).first()

    if not organization:
        organization = Organization(
            name=settings.ORGANIZATION_NAME,
            status=True
        )
        db.add(organization)
        db.flush()

    admin = db.query(User).filter(
        User.email == settings.ADMIN_EMAIL
    ).first()

    if not admin:
        db.add(User(
            organization_id=organization.id,
            full_name=settings.ADMIN_NAME,
            email=settings.ADMIN_EMAIL,
            password_hash=hash_password(settings.ADMIN_PASSWORD),
            role="siem_admin",
            is_active=True
        ))

    db.flush()
    seed_builtin_rules(db, organization.id)
    db.commit()


def seed_builtin_rules(db: Session, org_id) -> None:
    """Add any built-in rule that is missing. Existing rules (including ones an
    admin edited or disabled) are left exactly as they are."""
    have = {
        key for (key,) in db.query(DetectionRule.rule_key).filter(
            DetectionRule.organization_id == org_id
        )
    }
    for spec in BUILTIN_RULES:
        if spec["rule_key"] in have:
            continue
        tactic, technique_id, technique = mitre.resolve(spec["tactic"], spec["technique"], None)
        fields = {k: v for k, v in spec.items() if k not in ("tactic", "technique")}
        db.add(DetectionRule(
            organization_id=org_id,
            builtin=True,
            enabled=True,
            mitre_tactic_id=spec["tactic"],
            mitre_tactic=tactic,
            mitre_technique_id=technique_id,
            mitre_technique=technique,
            **fields,
        ))

    # Alerts raised before MITRE support have no mapping; fill them in from the rule.
    db.flush()
    for rule in db.query(DetectionRule).filter(DetectionRule.organization_id == org_id):
        db.query(Alert).filter(
            Alert.organization_id == org_id,
            Alert.rule_id == rule.rule_key,
            Alert.mitre_technique_id.is_(None),
        ).update({
            "mitre_tactic_id": rule.mitre_tactic_id,
            "mitre_tactic": rule.mitre_tactic,
            "mitre_technique_id": rule.mitre_technique_id,
            "mitre_technique": rule.mitre_technique,
        })
