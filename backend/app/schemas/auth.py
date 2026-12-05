import uuid
from datetime import datetime
from typing import Literal, get_args

from pydantic import BaseModel, EmailStr, Field, field_validator

Role = Literal[
    "super_admin",
    "admin",
    "operator",
    "viewer",
    "soc_l1",
    "soc_l2",
    "soc_l3",
    "soc_manager",
    "siem_admin",
    "auditor",
]

ALLOWED_ROLES = set(get_args(Role))


class LoginRequest(BaseModel):

    # Plain string on purpose: login must never fail on email syntax rules.
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class UserCreate(BaseModel):

    full_name: str = Field(min_length=2, max_length=255)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)

    role: Role = "soc_l1"


class UserUpdate(BaseModel):

    full_name: str | None = Field(default=None, min_length=2, max_length=255)
    role: Role | None = None
    is_active: bool | None = None


class UserResponse(BaseModel):

    id: uuid.UUID
    full_name: str
    email: str
    role: str
    is_active: bool
    created_at: datetime | None = None

    model_config = {"from_attributes": True}


class UserList(BaseModel):

    items: list[UserResponse]
    total: int


class TokenResponse(BaseModel):

    access_token: str
    token_type: str = "bearer"
    expires_in: int
