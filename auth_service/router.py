"""Authentication & Email OTP/MFA routes (/auth/register, /auth/login, /auth/verify-otp, /auth/resend-otp, /auth/me, /auth/password)."""

import re
from typing import Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session

from auth_service.email_otp import generate_otp_code, otp_store, send_otp_email
from auth_service.security import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)
from database import get_db
import models

router = APIRouter(prefix="/auth", tags=["Authentication"])

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthCredentials(BaseModel):
    email: str
    password: str

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not EMAIL_REGEX.match(normalized):
            raise ValueError("Invalid email address")
        return normalized

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if len(value) < 6:
            raise ValueError("Password must be at least 6 characters")
        return value


class OtpVerifyRequest(BaseModel):
    email: str
    otp: str
    purpose: Optional[Literal["register", "login"]] = None

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("otp")
    @classmethod
    def validate_otp(cls, value: str) -> str:
        cleaned = value.strip()
        if not re.fullmatch(r"\d{6}", cleaned):
            raise ValueError("OTP must be a 6-digit code")
        return cleaned


class OtpResendRequest(BaseModel):
    email: str
    purpose: Optional[Literal["register", "login"]] = None

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class PasswordUpdateRequest(BaseModel):
    current_password: str
    new_password: str

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        if len(value) < 6:
            raise ValueError("New password must be at least 6 characters")
        return value


def _serialize_user(user: models.User, scan_count: int | None = None) -> dict:
    data = {
        "id": str(user.id),
        "email": user.email,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }
    if scan_count is not None:
        data["scan_count"] = scan_count
    return data


def _resolve_purpose(user: models.User, requested: str | None) -> str:
    if requested:
        return requested
    return "login" if user.is_active else "register"


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_user(payload: AuthCredentials, db: Session = Depends(get_db)):
    existing = db.query(models.User).filter(models.User.email == payload.email).first()
    if existing and existing.is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    if existing:
        existing.password_hash = hash_password(payload.password)
        user = existing
    else:
        user = models.User(
            email=payload.email,
            password_hash=hash_password(payload.password),
            is_active=False,
        )
        db.add(user)

    db.flush()
    otp_code = generate_otp_code()
    otp_store.set_otp(user.email, otp_code, purpose="register")

    try:
        send_otp_email(user.email, otp_code, purpose="register")
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    db.commit()
    return {
        "requires_verification": True,
        "otp_purpose": "register",
        "email": user.email,
        "message": "Verification OTP sent to your email. Enter the 6-digit code to activate your account.",
    }


@router.post("/login")
def login_user(payload: AuthCredentials, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email not verified. Please verify your registration OTP first.",
        )

    otp_code = generate_otp_code()
    otp_store.set_otp(user.email, otp_code, purpose="login")
    try:
        send_otp_email(user.email, otp_code, purpose="login")
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    return {
        "requires_mfa": True,
        "requires_verification": True,
        "otp_purpose": "login",
        "email": user.email,
        "message": "We sent a 6-digit verification code to your email to complete sign in.",
    }


@router.post("/verify-otp")
def verify_otp(payload: OtpVerifyRequest, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == payload.email).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account not found for this email",
        )

    purpose = _resolve_purpose(user, payload.purpose)
    if purpose == "login" and not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email not verified. Please verify your registration OTP first.",
        )

    ok, msg = otp_store.verify_otp(payload.email, payload.otp, purpose=purpose)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)

    if not user.is_active:
        user.is_active = True
        db.commit()
        db.refresh(user)

    scan_count = db.query(models.Scan).filter(models.Scan.user_id == user.id).count()
    token = create_access_token(user.id, user.email)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": _serialize_user(user, scan_count=scan_count),
    }


@router.post("/resend-otp")
def resend_otp(payload: OtpResendRequest, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == payload.email).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account not found for this email",
        )

    purpose = _resolve_purpose(user, payload.purpose)
    if purpose == "register" and user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Account is already verified",
        )
    if purpose == "login" and not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account email is not verified yet",
        )

    if not otp_store.can_resend(user.email, purpose=purpose):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Please wait 30 seconds before requesting another OTP code",
        )

    otp_code = generate_otp_code()
    otp_store.set_otp(user.email, otp_code, purpose=purpose)
    try:
        send_otp_email(user.email, otp_code, purpose=purpose)
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    return {
        "message": "A new 6-digit verification code has been sent to your email.",
        "otp_purpose": purpose,
    }


@router.get("/me")
def get_me(
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan_count = db.query(models.Scan).filter(models.Scan.user_id == current_user.id).count()
    return _serialize_user(current_user, scan_count=scan_count)


@router.put("/password")
def change_password(
    payload: PasswordUpdateRequest,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )

    current_user.password_hash = hash_password(payload.new_password)
    db.commit()
    return {"message": "Password updated successfully"}
