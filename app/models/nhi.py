"""SQLAlchemy ORM models for Non-Human Identities and Audit Logs."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import StrEnum

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.database import Base


def utcnow() -> datetime:
    """Return current UTC timestamp (naive-compatible or timezone-aware UTC)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class NHIType(StrEnum):
    """Supported non-human identity types."""

    API_KEY = "API_KEY"
    SERVICE_ACCOUNT = "SERVICE_ACCOUNT"
    OAUTH_TOKEN = "OAUTH_TOKEN"
    SSH_KEY = "SSH_KEY"
    TLS_CERT = "TLS_CERT"


class NHISource(StrEnum):
    """Supported DevSecOps discovery sources."""

    GITHUB = "GitHub"
    KUBERNETES = "Kubernetes"
    VAULT = "Vault"
    CICD = "CI/CD"


class RiskLevel(StrEnum):
    """Risk severity levels derived from risk_score."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class NonHumanIdentity(Base):
    """ORM representation of a discovered Non-Human Identity (NHI)."""

    __tablename__ = "non_human_identities"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    nhi_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    permissions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    is_hardcoded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    source_location: Mapped[str | None] = mapped_column(String(512), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    secret_preview: Mapped[str | None] = mapped_column(String(128), nullable=True)

    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    risk_level: Mapped[str] = mapped_column(
        String(20), nullable=False, default=RiskLevel.LOW.value, index=True
    )
    risk_factors: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    recommendations: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    audit_logs: Mapped[list[AuditLog]] = relationship(
        "AuditLog", back_populates="nhi", cascade="all, delete-orphan"
    )


class AuditLog(Base):
    """Immutable audit trail for compliance (FSTEC #117 / GOST R 57580.1)."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, index=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    nhi_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("non_human_identities.id", ondelete="SET NULL"), nullable=True
    )
    nhi_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    risk_score_snapshot: Mapped[int | None] = mapped_column(Integer, nullable=True)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    compliance_standard: Mapped[str] = mapped_column(
        String(128), nullable=False, default="ФСТЭК № 117 / ГОСТ Р 57580.1"
    )

    nhi: Mapped[NonHumanIdentity | None] = relationship(
        "NonHumanIdentity", back_populates="audit_logs"
    )
