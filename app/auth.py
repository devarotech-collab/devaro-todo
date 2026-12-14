import os
import bcrypt
from dotenv import load_dotenv
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from fastapi import Request, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import User

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY", "dev-fallback-secret-key")
SESSION_COOKIE_NAME = "devaro_session"
SESSION_MAX_AGE = 60 * 60 * 24 * 7  # 7 days in seconds

serializer = URLSafeTimedSerializer(SECRET_KEY)


def hash_password(plain_password: str) -> str:
    """Hash a plain-text password using bcrypt."""
    password_bytes = plain_password.encode("utf-8")
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Check a plain-text password against a stored bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except ValueError:
        return False


def create_session_token(user_id: int) -> str:
    """Create a cryptographically signed token containing the user ID."""
    return serializer.dumps({"user_id": user_id})


def verify_session_token(token: str) -> int | None:
    """Verify the token signature and expiration; return user_id or None."""
    try:
        data = serializer.loads(token, max_age=SESSION_MAX_AGE)
        return data.get("user_id")
    except (BadSignature, SignatureExpired):
        return None


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    """Read the session cookie and return the logged-in User, or None if signed out."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    user_id = verify_session_token(token)
    if not user_id:
        return None
    return db.query(User).filter(User.id == user_id).first()
