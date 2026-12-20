"""SQLAlchemy ORM models aligned with infra/schema.sql."""

import uuid
from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text, Uuid
from sqlalchemy.orm import relationship
from database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id = Column(Uuid(as_uuid=False), primary_key=True, default=lambda: str(uuid.uuid4()))
    email = Column(String(255), nullable=False, unique=True, index=True)
    password_hash = Column(Text, nullable=False)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    scans = relationship("Scan", back_populates="user", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Uuid(as_uuid=False), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(Uuid(as_uuid=False), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    target_url = Column(Text, nullable=False)
    status = Column(String(20), nullable=False, default="queued")
    scanners_run = Column(Integer, nullable=False, default=0)
    scanners_total = Column(Integer, nullable=False, default=7)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    user = relationship("User", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="scan", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Uuid(as_uuid=False), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(Uuid(as_uuid=False), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    vuln_type = Column(String(80), nullable=False, index=True)
    severity = Column(String(16), nullable=False, default="Medium", index=True)
    cvss_score = Column(Float, nullable=True)
    description = Column(Text, nullable=False)
    evidence = Column(Text, nullable=True)
    payload_used = Column(Text, nullable=True)
    request_url = Column(Text, nullable=True)
    request_method = Column(String(10), nullable=True)
    ai_score = Column(Float, nullable=True)
    ai_label = Column(String(20), nullable=True)
    ai_reasoning = Column(Text, nullable=True)
    nlp_summary = Column(Text, nullable=True)
    confirmed = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    scan = relationship("Scan", back_populates="findings")


class Report(Base):
    __tablename__ = "reports"

    id = Column(Uuid(as_uuid=False), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(Uuid(as_uuid=False), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    s3_key = Column(Text, nullable=True)
    s3_url = Column(Text, nullable=True)
    status = Column(String(20), nullable=False, default="pending")
    generated_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    scan = relationship("Scan", back_populates="reports")
