"""Pydantic v2 schemas for API requests and responses."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.models.nhi import NHISource, NHIType, RiskLevel


class RiskFactorSchema(BaseModel):
    """Triggered risk rule details."""

    rule_id: str
    title: str
    points: int
    severity: str
    description: str
    recommendation: str


class NonHumanIdentityResponse(BaseModel):
    """Serialized Non-Human Identity returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    nhi_type: NHIType
    source: NHISource
    owner: str | None = None
    permissions: list[str] = Field(default_factory=list)
    created_at: datetime
    last_used_at: datetime | None = None
    expires_at: datetime | None = None
    is_hardcoded: bool = False
    source_location: str | None = None
    status: str = "active"
    secret_preview: str | None = None
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    risk_factors: list[dict[str, Any]] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)


class NHIListResponse(BaseModel):
    """Paginated/filtered list of NHI records."""

    total: int
    items: list[NonHumanIdentityResponse]


class DashboardStatsResponse(BaseModel):
    """Aggregated analytics for the NHI Governance dashboard."""

    total_nhi: int
    over_permissioned_count: int
    over_permissioned_pct: float
    eternal_secrets_count: int
    orphan_keys_count: int
    hardcoded_leaks_count: int
    average_risk_score: float
    by_risk_level: dict[str, int]
    by_source: dict[str, int]
    by_type: dict[str, int]


class ScanFindingSchema(BaseModel):
    """Single NHI finding produced by a read-only scanner."""

    name: str
    nhi_type: NHIType
    source: NHISource
    owner: str | None = None
    permissions: list[str] = Field(default_factory=list)
    expires_at: datetime | None = None
    last_used_at: datetime | None = None
    is_hardcoded: bool = False
    source_location: str | None = None
    secret_preview: str | None = None
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    risk_factors: list[dict[str, Any]] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    nhi_id: str | None = None


class ScanUploadResponse(BaseModel):
    """Result of uploading a configuration file for read-only audit."""

    filename: str
    scanner_used: str
    findings_count: int
    findings: list[ScanFindingSchema]
    audit_log_id: str


class RotateResponse(BaseModel):
    """Result of rotating an NHI secret/token."""

    id: str
    name: str
    status: str
    previous_risk_score: int
    new_risk_score: int
    new_risk_level: RiskLevel
    new_expires_at: datetime
    secret_preview: str
    audit_log_id: str
    message: str


class AuditLogResponse(BaseModel):
    """Audit log entry for FSTEC #117 / GOST R 57580.1 compliance."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    timestamp: datetime
    event_type: str
    nhi_id: str | None = None
    nhi_name: str | None = None
    actor: str
    source: str | None = None
    risk_score_snapshot: int | None = None
    details: str
    compliance_standard: str


class AuditLogListResponse(BaseModel):
    """List of audit log entries."""

    total: int
    items: list[AuditLogResponse]
