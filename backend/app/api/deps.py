import uuid

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import decode_access_token
from app.models.user import User

bearer = HTTPBearer(auto_error=False)

# Role hierarchy:
# - super_admin (and bootstrapped siem_admin): full system control (manage all users, delete rules, demo data)
# - admin: manage operator/viewer users, create/edit/toggle detection rules, view audit logs
# - operator (and legacy soc_* roles): ingest events, create/edit/map alerts, work tickets
# - viewer (and legacy auditor): read-only security data, can create/edit/close tickets
SUPER_ADMIN_ROLES = ("super_admin", "siem_admin")
ADMIN_ROLES = ("super_admin", "siem_admin", "admin")
WRITE_ROLES = (
    "super_admin",
    "siem_admin",
    "admin",
    "operator",
    "soc_manager",
    "soc_l3",
    "soc_l2",
    "soc_l1",
)
READONLY_ROLES = ("viewer", "auditor")


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:

    if credentials is None:
        raise HTTPException(status_code=401, detail="Authentication required")

    payload = decode_access_token(credentials.credentials)

    if not payload or not payload.get("sub"):
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    try:
        user_id = uuid.UUID(payload["sub"])
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid token subject")

    user = db.query(User).filter(
        User.id == user_id,
        User.is_active.is_(True)
    ).first()

    if not user:
        raise HTTPException(status_code=401, detail="User not found or inactive")

    return user


def require_roles(*roles: str):

    def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return current_user

    return role_checker
