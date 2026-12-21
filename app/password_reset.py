import os
import smtplib
from email.message import EmailMessage
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-change-me")
RESET_SALT = "devaro-password-reset-v1"


def create_reset_token(email: str) -> str:
    """Create a signed, time-stamped token for password reset."""
    serializer = URLSafeTimedSerializer(SECRET_KEY)
    return serializer.dumps(email, salt=RESET_SALT)


def verify_reset_token(token: str, max_age: int = 900) -> str | None:
    """Verify token and return email if valid and under 15 minutes (900s) old."""
    serializer = URLSafeTimedSerializer(SECRET_KEY)
    try:
        return serializer.loads(token, salt=RESET_SALT, max_age=max_age)
    except (BadSignature, SignatureExpired):
        return None


def send_reset_email(to_email: str, reset_url: str) -> bool:
    """Send reset link via Gmail SMTP, or print to console if SMTP is not configured."""
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
    smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com")
    smtp_port = int(os.getenv("SMTP_PORT", "465"))

    # Local dev fallback: print the link in the terminal if Gmail SMTP isn't set yet
    if not smtp_user or not smtp_password:
        print("\n" + "=" * 60)
        print(f"[DEV MODE] Password Reset Link for {to_email}:")
        print(reset_url)
        print("=" * 60 + "\n")
        return True

    msg = EmailMessage()
    msg["Subject"] = "Reset Your Devaro To-Do Password"
    msg["From"] = smtp_user
    msg["To"] = to_email
    msg.set_content(
        f"Hello,\n\n"
        f"We received a request to reset your Devaro To-Do password.\n"
        f"Click the link below to set a new password (expires in 15 minutes):\n\n"
        f"{reset_url}\n\n"
        f"If you did not request this, you can safely ignore this email.\n"
    )

    with smtplib.SMTP_SSL(smtp_host, smtp_port) as server:
        server.login(smtp_user, smtp_password)
        server.send_message(msg)
    return True