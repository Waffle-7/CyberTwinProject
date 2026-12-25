from pydantic import BaseModel, EmailStr, field_validator

from app.core.roles import HUMAN_ROLES, Role, is_valid_role


class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = Role.ANALYST.value

    @field_validator("role")
    @classmethod
    def _check_role(cls, v: str) -> str:
        if v not in HUMAN_ROLES:
            raise ValueError(f"role must be one of {sorted(HUMAN_ROLES)}")
        return v


class UserResponse(BaseModel):
    id: int
    username: str
    email: EmailStr
    role: str

    class Config:
        from_attributes = True


class RoleUpdate(BaseModel):
    role: str

    @field_validator("role")
    @classmethod
    def _check_role(cls, v: str) -> str:
        if not is_valid_role(v):
            raise ValueError("invalid role")
        return v
