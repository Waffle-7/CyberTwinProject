"""Admin-only user management endpoints.

Listing users and changing roles are privileged actions, so every role change
emits a privacy audit log entry (PDPL accountability).
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.roles import Role
from app.models.user import User
from app.schemas.user import RoleUpdate, UserResponse
from app.services.privacy_service import record_audit
from app.utils.dependencies import require_roles

router = APIRouter(prefix="/admin", tags=["Admin"])


@router.get("/users", response_model=list[UserResponse])
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(Role.ADMIN.value)),
):
    return db.query(User).order_by(User.id).all()


@router.patch("/users/{user_id}/role", response_model=UserResponse)
def change_role(
    user_id: int,
    payload: RoleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(Role.ADMIN.value)),
):
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")

    if target.id == current_user.id and payload.role != Role.ADMIN.value:
        raise HTTPException(status_code=400, detail="Admins cannot demote themselves")

    previous = target.role
    if previous == payload.role:
        return target

    target.role = payload.role
    db.commit()
    db.refresh(target)

    record_audit(
        db,
        user_id=current_user.id,
        action="user.role_change",
        target_type="user",
        target_id=str(target.id),
        metadata={"from": previous, "to": payload.role, "target_username": target.username},
        forensic_hold=True,
    )
    return target
