"""Redis-backed 6-digit OTP generation, storage, rate-limiting, and SMTP email delivery."""

from email.message import EmailMessage
import hashlib
import os
import secrets
import smtplib
import redis

OTP_TTL_SECONDS = 600
RESEND_COOLDOWN_SECONDS = 30
MAX_OTP_ATTEMPTS = 5


class OtpStore:
    """Stores hashed OTPs and attempt/cooldown counters in Redis (with in-memory test fallback)."""

    def __init__(self):
        self._memory: dict[str, tuple[str, int]] = {}
        self._client = None

    def _get_redis(self):
        url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        try:
            if self._client is None:
                self._client = redis.Redis.from_url(url, decode_responses=True, socket_timeout=2)
            self._client.ping()
            return self._client
        except Exception:
            return None

    def _hash_otp(self, email: str, otp: str, purpose: str) -> str:
        secret = os.getenv("JWT_SECRET", "vulkn-dev-secret-change-in-production-32b")
        return hashlib.sha256(
            f"{purpose}:{email.lower()}:{otp}:{secret}".encode("utf-8")
        ).hexdigest()

    def _keys(self, email: str, purpose: str) -> tuple[str, str, str]:
        normalized = email.strip().lower()
        return (
            f"vulkn:otp:{purpose}:{normalized}",
            f"vulkn:otp_attempts:{purpose}:{normalized}",
            f"vulkn:otp_cooldown:{purpose}:{normalized}",
        )

    def set_otp(self, email: str, otp: str, purpose: str = "register") -> None:
        normalized = email.strip().lower()
        hashed = self._hash_otp(normalized, otp, purpose)
        otp_key, attempts_key, cooldown_key = self._keys(normalized, purpose)
        r = self._get_redis()
        if r is not None:
            r.setex(otp_key, OTP_TTL_SECONDS, hashed)
            r.setex(attempts_key, OTP_TTL_SECONDS, "0")
            r.setex(cooldown_key, RESEND_COOLDOWN_SECONDS, "1")
        else:
            self._memory[otp_key] = (hashed, 0)

    def can_resend(self, email: str, purpose: str = "register") -> bool:
        _, _, cooldown_key = self._keys(email, purpose)
        r = self._get_redis()
        if r is not None:
            return not r.exists(cooldown_key)
        return True

    def verify_otp(self, email: str, otp: str, purpose: str = "register") -> tuple[bool, str]:
        normalized = email.strip().lower()
        candidate_hash = self._hash_otp(normalized, (otp or "").strip(), purpose)
        otp_key, attempts_key, cooldown_key = self._keys(normalized, purpose)
        r = self._get_redis()

        if r is not None:
            stored_hash = r.get(otp_key)
            if not stored_hash:
                return False, "OTP has expired or was not requested. Please request a new code."

            attempts = int(r.get(attempts_key) or "0")
            if attempts >= MAX_OTP_ATTEMPTS:
                r.delete(otp_key)
                return False, "Too many failed attempts. Please request a new OTP code."

            if secrets.compare_digest(stored_hash, candidate_hash):
                r.delete(otp_key, attempts_key, cooldown_key)
                return True, "Verified"

            new_attempts = r.incr(attempts_key)
            if new_attempts >= MAX_OTP_ATTEMPTS:
                r.delete(otp_key)
                return False, "Too many failed attempts. Please request a new OTP code."
            return False, "Invalid OTP code."

        entry = self._memory.get(otp_key)
        if not entry:
            return False, "OTP has expired or was not requested. Please request a new code."
        stored_hash, attempts = entry
        if attempts >= MAX_OTP_ATTEMPTS:
            self._memory.pop(otp_key, None)
            return False, "Too many failed attempts. Please request a new OTP code."
        if secrets.compare_digest(stored_hash, candidate_hash):
            self._memory.pop(otp_key, None)
            return True, "Verified"
        attempts += 1
        if attempts >= MAX_OTP_ATTEMPTS:
            self._memory.pop(otp_key, None)
            return False, "Too many failed attempts. Please request a new OTP code."
        self._memory[otp_key] = (stored_hash, attempts)
        return False, "Invalid OTP code."


otp_store = OtpStore()


def generate_otp_code() -> str:
    """Generates a cryptographically random 6-digit OTP string."""
    return f"{secrets.randbelow(900000) + 100000}"


def send_otp_email(recipient_email: str, otp_code: str, purpose: str = "register") -> None:
    """Sends a verification or MFA OTP email using configured SMTP settings (default local Mailpit)."""
    smtp_host = os.getenv("SMTP_HOST", "localhost")
    smtp_port = int(os.getenv("SMTP_PORT", "1025"))
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
    use_tls = os.getenv("SMTP_USE_TLS", "false").strip().lower() in ("1", "true", "yes")
    sender = os.getenv("SMTP_FROM", "VULKN Security <noreply@vulkn.local>")

    msg = EmailMessage()
    if purpose == "login":
        msg["Subject"] = "VULKN Sign-In Verification Code"
        body = (
            "A sign-in attempt was made for your VULKN account.\n\n"
            f"Your 6-digit verification code is: {otp_code}\n\n"
            "This code expires in 10 minutes.\n"
            "If this was not you, change your password immediately.\n"
        )
    else:
        msg["Subject"] = "VULKN Account Verification Code"
        body = (
            "Welcome to VULKN.\n\n"
            f"Your 6-digit email verification code is: {otp_code}\n\n"
            "This code expires in 10 minutes.\n"
            "If you did not request this, you can safely ignore this email.\n"
        )

    msg["From"] = sender
    msg["To"] = recipient_email
    msg.set_content(body)

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
            if use_tls:
                server.starttls()
            if smtp_user and smtp_password:
                server.login(smtp_user, smtp_password)
            server.send_message(msg)
    except Exception as exc:
        raise RuntimeError(f"Failed to send verification email via {smtp_host}:{smtp_port}: {exc}") from exc
