import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import ADMIN_ROLES, SUPER_ADMIN_ROLES, require_roles
from app.core.database import get_db
from app.core.security import hash_password
from app.models.user import User
from app.schemas.auth import UserCreate, UserList, UserResponse, UserUpdate
from app.services.audit import record_audit

router = APIRouter(prefix="/users", tags=["Users"])

admin_only = require_roles(*ADMIN_ROLES)


@router.get("", response_model=UserList)
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_only),
):
    items = db.query(User).filter(
        User.organization_id == current_user.organization_id
    ).order_by(User.created_at.desc()).all()
    return {"items": items, "total": len(items)}


@router.post("", response_model=UserResponse, status_code=201)
def create_managed_user(
    body: UserCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_only),
):
    if body.role in ADMIN_ROLES and current_user.role not in SUPER_ADMIN_ROLES:
        raise HTTPException(
            status_code=403,
            detail="Only a Super Admin can create Super Admin or Admin accounts",
        )

    email = body.email.strip().lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="Email already registered")

    new_user = User(
        organization_id=current_user.organization_id,
        full_name=body.full_name.strip(),
        email=email,
        password_hash=hash_password(body.password),
        role=body.role,
        is_active=True,
    )
    db.add(new_user)
    db.flush()
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="user.create",
        category="users",
        actor=current_user,
        target_type="user",
        target_id=str(new_user.id),
        details=f"Created user {new_user.full_name} ({new_user.email}) with role {new_user.role}",
    )
    db.commit()
    db.refresh(new_user)
    return new_user


@router.patch("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_only),
):
    target = db.query(User).filter(
        User.id == user_id,
        User.organization_id == current_user.organization_id,
    ).first()
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")

    changes = body.model_dump(exclude_unset=True)
    if target.id == current_user.id:
        if changes.get("is_active") is False:
            raise HTTPException(status_code=400, detail="You cannot deactivate your own account")
        if "role" in changes and changes["role"] != target.role:
            raise HTTPException(status_code=400, detail="You cannot change your own role")

    is_super = current_user.role in SUPER_ADMIN_ROLES
    if not is_super:
        if target.role in ADMIN_ROLES:
            raise HTTPException(
                status_code=403,
                detail="Only a Super Admin can modify Admin or Super Admin accounts",
            )
        if changes.get("role") in ADMIN_ROLES:
            raise HTTPException(
                status_code=403,
                detail="Only a Super Admin can assign Admin or Super Admin roles",
            )

    if "full_name" in changes and changes["full_name"] is not None:
        target.full_name = changes["full_name"].strip()
    if "role" in changes and changes["role"] is not None:
        target.role = changes["role"]
    if "is_active" in changes and changes["is_active"] is not None:
        target.is_active = changes["is_active"]

    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="user.update",
        category="users",
        actor=current_user,
        target_type="user",
        target_id=str(target.id),
        details=f"Updated user {target.full_name} ({target.email}): role={target.role}, active={target.is_active}",
    )
    db.commit()
    db.refresh(target)
    return target
