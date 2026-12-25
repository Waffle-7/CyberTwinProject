from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.schemas.user import UserCreate, UserResponse
from app.schemas.auth import LoginRequest, LoginResponse
from app.services.user_service import create_user, get_user_by_username, get_user_by_email
from app.services.auth_service import authenticate_user
from app.utils.security import create_access_token
from app.routes.mfa import issue_mfa_challenge

from app.utils.dependencies import get_current_user


router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.get("/me", response_model=UserResponse)
def read_me(current_user=Depends(get_current_user)):
    return current_user


@router.post("/register", response_model=UserResponse)
def register(user: UserCreate, db: Session = Depends(get_db)):
    if get_user_by_username(db, user.username):
        raise HTTPException(status_code=400, detail="Username already exists")

    if get_user_by_email(db, user.email):
        raise HTTPException(status_code=400, detail="Email already exists")

    return create_user(db, user)


@router.post("/login", response_model=LoginResponse)
def login(login_data: LoginRequest, db: Session = Depends(get_db)):
    user = authenticate_user(db, login_data.email, login_data.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if user.mfa_enabled:
        return LoginResponse(
            mfa_required=True,
            mfa_challenge=issue_mfa_challenge(user),
        )

    token = create_access_token({"sub": user.username, "role": user.role, "user_id": user.id})
    return LoginResponse(access_token=token, token_type="bearer")