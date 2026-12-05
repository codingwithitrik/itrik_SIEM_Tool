from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import ADMIN_ROLES, SUPER_ADMIN_ROLES, get_current_user, require_roles
from app.core.config import settings
from app.core.database import get_db
from app.core.ratelimit import login_limiter
from app.core.security import (
    burn_password_check,
    create_access_token,
    hash_password,
    verify_password,
)
from app.models.organization import Organization
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    TokenResponse,
    UserCreate,
    UserResponse,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(request: LoginRequest, http_request: Request, db: Session = Depends(get_db)):

    client = http_request.client.host if http_request.client else "unknown"
    limiter_key = f"{client}:{request.email}"

    if login_limiter.is_blocked(limiter_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Try again in a few minutes.",
        )

    user = db.query(User).filter(User.email == request.email).first()

    if user is None:
        burn_password_check(request.password)
        valid = False
    else:
        valid = user.is_active and verify_password(request.password, user.password_hash)

    if not valid or user is None:
        login_limiter.record_failure(limiter_key)
        org = user.organization if user else None
        org_id = user.organization_id if user else db.query(Organization.id).order_by(Organization.created_at).scalar()
        if org_id:
            record_audit(
                db,
                organization_id=org_id,
                action="auth.login_failed",
                category="auth",
                status="failure",
                actor=user,
                actor_email=request.email,
                actor_name=user.full_name if user else request.email,
                actor_role=user.role if user else "unknown",
                target_type="user",
                target_id=str(user.id) if user else None,
                details=f"Failed login attempt for {request.email}",
                ip_address=client,
            )
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    login_limiter.clear(limiter_key)
    record_audit(
        db,
        organization_id=user.organization_id,
        action="auth.login",
        category="auth",
        status="success",
        actor=user,
        target_type="user",
        target_id=str(user.id),
        details=f"{user.full_name} signed in ({user.role})",
        ip_address=client,
    )
    db.commit()

    return {
        "access_token": create_access_token(user.id, user.role),
        "token_type": "bearer",
        "expires_in": settings.ACCESS_TOKEN_MINUTES * 60,
    }


@router.get("/me", response_model=UserResponse)
def get_profile(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/users", response_model=UserResponse, status_code=201)
def create_user(
    request: UserCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ADMIN_ROLES)),
):
    if request.role in ADMIN_ROLES and current_user.role not in SUPER_ADMIN_ROLES:
        raise HTTPException(
            status_code=403,
            detail="Only a Super Admin can create Super Admin or Admin accounts",
        )

    email = request.email.strip().lower()

    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="Email already registered")

    new_user = User(
        organization_id=current_user.organization_id,
        full_name=request.full_name.strip(),
        email=email,
        password_hash=hash_password(request.password),
        role=request.role,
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
