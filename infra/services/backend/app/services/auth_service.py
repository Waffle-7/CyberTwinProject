from sqlalchemy.orm import Session

from app.models.user import User
from app.services.user_service import get_user_by_email
from app.utils.security import verify_password


def authenticate_user(db: Session, email: str, password: str) -> User | None:
    """Validate credentials; return the User if ok, None otherwise.

    Token issuance is handled by the caller because MFA can intercept and issue
    a short-lived challenge token instead of a full access token.
    """
    user = get_user_by_email(db, email.strip())
    if user is None:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user
