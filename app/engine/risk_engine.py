"""Risk & Compliance Engine for evaluating Non-Human Identities (NHI)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.models.nhi import NonHumanIdentity, RiskLevel

OVER_PRIVILEGED_EXACT = frozenset(
    {
        "admin",
        "cluster-admin",
        "*",
        "*:*",
        "write:all",
        "secrets:*",
        "full-access",
        "superuser",
        "root",
    }
)

MAX_SECRET_LIFETIME_DAYS = 365
STALE_KEY_DAYS = 90


@dataclass(frozen=True)
class RiskAssessment:
    """Result of evaluating an NHI against all compliance rules."""

    risk_score: int
    risk_level: RiskLevel
    risk_factors: list[dict]
    recommendations: list[str]
    is_over_permissioned: bool
    is_eternal_secret: bool
    is_orphan_or_stale: bool
    is_hardcoded_leak: bool


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _normalize_dt(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def is_permission_excessive(permission: str) -> bool:
    """Return True if a single permission string represents over-privilege."""
    norm = permission.strip().lower()
    if not norm:
        return False
    if norm in OVER_PRIVILEGED_EXACT:
        return True
    if norm.endswith(":*") or norm.endswith("/*") or norm == "write:*":
        return True
    tokens = [t for t in re.split(r"[:/_\-\s]+", norm) if t]
    return "admin" in tokens or "superuser" in tokens or "cluster-admin" in norm


def score_to_level(score: int) -> RiskLevel:
    """Map numeric risk score (0-100) to RiskLevel."""
    if score >= 75:
        return RiskLevel.CRITICAL
    if score >= 50:
        return RiskLevel.HIGH
    if score >= 25:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def evaluate_nhi_risk(
    *,
    permissions: list[str] | None = None,
    created_at: datetime | None = None,
    last_used_at: datetime | None = None,
    expires_at: datetime | None = None,
    owner: str | None = None,
    is_hardcoded: bool = False,
    now: datetime | None = None,
) -> RiskAssessment:
    """Evaluate an NHI's risk score (0-100) and generate least-privilege recommendations."""
    ref_now = _normalize_dt(now) or _utcnow()
    ref_created = _normalize_dt(created_at) or ref_now
    ref_last_used = _normalize_dt(last_used_at)
    ref_expires = _normalize_dt(expires_at)
    perms = permissions or []

    factors: list[dict] = []
    recommendations: list[str] = []
    raw_score = 0

    # Rule 1: Over-Permissioning (+40)
    excessive_perms = [p for p in perms if is_permission_excessive(p)]
    is_over_permissioned = len(excessive_perms) > 0
    if is_over_permissioned:
        raw_score += 40
        rec = (
            f"Принцип наименьших привилегий: замените избыточные права "
            f"({', '.join(excessive_perms)}) на гранулярные read/write роли "
            f"для конкретного namespace или ресурса."
        )
        factors.append(
            {
                "rule_id": "OVER_PERMISSIONING",
                "title": "Over-Permissioning",
                "points": 40,
                "severity": "High",
                "description": f"Обнаружены избыточные привилегии: {', '.join(excessive_perms)}.",
                "recommendation": rec,
            }
        )
        recommendations.append(rec)

    # Rule 2: Eternal Secret (+30)
    is_eternal_secret = ref_expires is None or (
        (ref_expires - ref_created) > timedelta(days=MAX_SECRET_LIFETIME_DAYS)
    )
    if is_eternal_secret:
        raw_score += 30
        reason = (
            "срок действия (expires_at) не задан"
            if ref_expires is None
            else f"срок жизни превышает {MAX_SECRET_LIFETIME_DAYS} дней"
        )
        rec = (
            "Установите TTL секрета не более 90 дней и настройте автоматическую "
            "ротацию через HashiCorp Vault или встроенный механизм провайдера."
        )
        factors.append(
            {
                "rule_id": "ETERNAL_SECRET",
                "title": "Вечный секрет",
                "points": 30,
                "severity": "Medium",
                "description": f"Секрет не имеет ограниченного срока жизни ({reason}).",
                "recommendation": rec,
            }
        )
        recommendations.append(rec)

    # Rule 3: Shadow / Orphan Key (+30)
    has_no_owner = owner is None or not owner.strip()
    is_stale = ref_last_used is not None and (ref_now - ref_last_used) > timedelta(
        days=STALE_KEY_DAYS
    )
    is_orphan_or_stale = has_no_owner or is_stale
    if is_orphan_or_stale:
        raw_score += 30
        reasons: list[str] = []
        if has_no_owner:
            reasons.append("отсутствует владелец (owner=None)")
        if is_stale:
            reasons.append(f"не использовался более {STALE_KEY_DAYS} дней")
        rec = (
            "Назначьте ответственного владельца (сервис/команду) или отзовите "
            "неиспользуемую идентичность после проверки зависимостей."
        )
        factors.append(
            {
                "rule_id": "SHADOW_ORPHAN_KEY",
                "title": "Теневой / сиротский ключ",
                "points": 30,
                "severity": "Medium",
                "description": f"Обнаружен теневой/сиротский ключ: {'; '.join(reasons)}.",
                "recommendation": rec,
            }
        )
        recommendations.append(rec)

    # Rule 4: Hardcoded Secret Leak (+50)
    is_hardcoded_leak = bool(is_hardcoded)
    if is_hardcoded_leak:
        raw_score += 50
        rec = (
            "Немедленно отзовите скомпрометированный секрет, удалите его из кода/конфига "
            "и перенесите в защищённое хранилище (Vault / K8s ExternalSecrets)."
        )
        factors.append(
            {
                "rule_id": "CODE_LEAK",
                "title": "Утечка в коде",
                "points": 50,
                "severity": "Critical",
                "description": "Обнаружен хардкод секрета в репозитории или конфигурационном файле.",
                "recommendation": rec,
            }
        )
        recommendations.append(rec)

    final_score = min(100, raw_score)
    risk_level = score_to_level(final_score)

    if not recommendations:
        recommendations.append(
            "Идентичность соответствует базовым требованиям наименьших привилегий. "
            "Продолжайте плановый мониторинг и ротацию."
        )

    return RiskAssessment(
        risk_score=final_score,
        risk_level=risk_level,
        risk_factors=factors,
        recommendations=recommendations,
        is_over_permissioned=is_over_permissioned,
        is_eternal_secret=is_eternal_secret,
        is_orphan_or_stale=is_orphan_or_stale,
        is_hardcoded_leak=is_hardcoded_leak,
    )


def apply_risk_assessment(nhi: NonHumanIdentity, now: datetime | None = None) -> RiskAssessment:
    """Compute and persist risk fields directly onto a NonHumanIdentity ORM instance."""
    assessment = evaluate_nhi_risk(
        permissions=nhi.permissions,
        created_at=nhi.created_at,
        last_used_at=nhi.last_used_at,
        expires_at=nhi.expires_at,
        owner=nhi.owner,
        is_hardcoded=nhi.is_hardcoded,
        now=now,
    )
    nhi.risk_score = assessment.risk_score
    nhi.risk_level = assessment.risk_level.value
    nhi.risk_factors = assessment.risk_factors
    nhi.recommendations = assessment.recommendations
    return assessment
