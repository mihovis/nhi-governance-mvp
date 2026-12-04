"""FastAPI REST API endpoints for NHI Governance MVP."""

from __future__ import annotations

import csv
import io
import json
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.engine.risk_engine import apply_risk_assessment, evaluate_nhi_risk
from app.models.database import get_db
from app.models.nhi import AuditLog, NHISource, NHIType, NonHumanIdentity, RiskLevel
from app.models.schemas import (
    AuditLogListResponse,
    AuditLogResponse,
    DashboardStatsResponse,
    NHIListResponse,
    NonHumanIdentityResponse,
    RotateResponse,
    ScanFindingSchema,
    ScanUploadResponse,
)
from app.scanners.dispatcher import scan_content

router = APIRouter(prefix="/api", tags=["NHI Governance"])


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@router.get("/nhi", response_model=NHIListResponse)
def list_nhi(
    nhi_type: NHIType | None = Query(default=None, description="Фильтр по типу NHI"),
    source: NHISource | None = Query(default=None, description="Фильтр по источнику"),
    risk_level: RiskLevel | None = Query(default=None, description="Фильтр по уровню риска"),
    search: str | None = Query(default=None, description="Поиск по имени или владельцу"),
    db: Session = Depends(get_db),
) -> NHIListResponse:
    """Return Non-Human Identities with optional filtering by type, source, and risk level."""
    query = db.query(NonHumanIdentity)
    if nhi_type is not None:
        query = query.filter(NonHumanIdentity.nhi_type == nhi_type.value)
    if source is not None:
        query = query.filter(NonHumanIdentity.source == source.value)
    if risk_level is not None:
        query = query.filter(NonHumanIdentity.risk_level == risk_level.value)
    if search:
        pattern = f"%{search.strip()}%"
        query = query.filter(
            NonHumanIdentity.name.ilike(pattern) | NonHumanIdentity.owner.ilike(pattern)
        )

    items = query.order_by(desc(NonHumanIdentity.risk_score), NonHumanIdentity.name).all()
    return NHIListResponse(
        total=len(items),
        items=[NonHumanIdentityResponse.model_validate(item) for item in items],
    )


@router.get("/stats", response_model=DashboardStatsResponse)
def get_stats(db: Session = Depends(get_db)) -> DashboardStatsResponse:
    """Return aggregated NHI governance metrics for the dashboard."""
    all_nhi = db.query(NonHumanIdentity).all()
    total = len(all_nhi)

    by_risk_level = {lvl.value: 0 for lvl in RiskLevel}
    by_source: dict[str, int] = {}
    by_type: dict[str, int] = {}

    over_permissioned = 0
    eternal_secrets = 0
    orphan_keys = 0
    hardcoded_leaks = 0
    total_score = 0

    for item in all_nhi:
        total_score += item.risk_score
        by_risk_level[item.risk_level] = by_risk_level.get(item.risk_level, 0) + 1
        by_source[item.source] = by_source.get(item.source, 0) + 1
        by_type[item.nhi_type] = by_type.get(item.nhi_type, 0) + 1

        rule_ids = {f.get("rule_id") for f in (item.risk_factors or [])}
        if "OVER_PERMISSIONING" in rule_ids:
            over_permissioned += 1
        if "ETERNAL_SECRET" in rule_ids:
            eternal_secrets += 1
        if "SHADOW_ORPHAN_KEY" in rule_ids:
            orphan_keys += 1
        if "CODE_LEAK" in rule_ids:
            hardcoded_leaks += 1

    over_pct = round((over_permissioned / total) * 100, 1) if total > 0 else 0.0
    avg_score = round(total_score / total, 1) if total > 0 else 0.0

    return DashboardStatsResponse(
        total_nhi=total,
        over_permissioned_count=over_permissioned,
        over_permissioned_pct=over_pct,
        eternal_secrets_count=eternal_secrets,
        orphan_keys_count=orphan_keys,
        hardcoded_leaks_count=hardcoded_leaks,
        average_risk_score=avg_score,
        by_risk_level=by_risk_level,
        by_source=by_source,
        by_type=by_type,
    )


@router.post("/scan/upload", response_model=ScanUploadResponse)
async def scan_uploaded_file(
    file: UploadFile = File(...),
    persist: bool = Query(
        default=True, description="Сохранить найденные NHI в инвентарь и журнал аудита"
    ),
    db: Session = Depends(get_db),
) -> ScanUploadResponse:
    """Accept a YAML/ENV/JSON/config file for instant Read-Only security audit."""
    raw_bytes = await file.read()
    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=400, detail="Файл должен быть в кодировке UTF-8."
        ) from exc

    filename = file.filename or "uploaded_config"
    try:
        scanner_used, discovered = scan_content(content, filename=filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = _utcnow()
    findings_out: list[ScanFindingSchema] = []

    for item in discovered:
        assessment = evaluate_nhi_risk(
            permissions=item.permissions,
            created_at=now,
            last_used_at=now,
            expires_at=None,
            owner=item.owner,
            is_hardcoded=item.is_hardcoded,
            now=now,
        )

        nhi_id: str | None = None
        if persist:
            nhi_record = NonHumanIdentity(
                name=item.name,
                nhi_type=item.nhi_type.value,
                source=item.source.value,
                owner=item.owner,
                permissions=item.permissions,
                created_at=now,
                last_used_at=now,
                expires_at=None,
                is_hardcoded=item.is_hardcoded,
                source_location=item.source_location,
                status="active",
                secret_preview=item.secret_preview,
            )
            apply_risk_assessment(nhi_record, now=now)
            db.add(nhi_record)
            db.flush()
            nhi_id = nhi_record.id

            db.add(
                AuditLog(
                    timestamp=now,
                    event_type="SCAN_FINDING",
                    nhi_id=nhi_record.id,
                    nhi_name=nhi_record.name,
                    actor="read-only-scanner",
                    source=nhi_record.source,
                    risk_score_snapshot=nhi_record.risk_score,
                    details=(
                        f"Обнаружен NHI '{nhi_record.name}' ({nhi_record.nhi_type}) "
                        f"при сканировании '{filename}' [{scanner_used}]. "
                        f"Risk Score: {nhi_record.risk_score} ({nhi_record.risk_level})."
                    ),
                )
            )

        findings_out.append(
            ScanFindingSchema(
                name=item.name,
                nhi_type=item.nhi_type,
                source=item.source,
                owner=item.owner,
                permissions=item.permissions,
                expires_at=None,
                last_used_at=now,
                is_hardcoded=item.is_hardcoded,
                source_location=item.source_location,
                secret_preview=item.secret_preview,
                risk_score=assessment.risk_score,
                risk_level=assessment.risk_level,
                risk_factors=assessment.risk_factors,
                recommendations=assessment.recommendations,
                nhi_id=nhi_id,
            )
        )

    scan_audit = AuditLog(
        timestamp=now,
        event_type="READ_ONLY_SCAN",
        nhi_id=None,
        nhi_name=filename,
        actor="api-upload",
        source=scanner_used,
        risk_score_snapshot=max((f.risk_score for f in findings_out), default=0),
        details=(
            f"Выполнен Read-Only аудит файла '{filename}' ({scanner_used}). "
            f"Обнаружено сущностей: {len(findings_out)}."
        ),
    )
    db.add(scan_audit)
    db.commit()
    db.refresh(scan_audit)

    return ScanUploadResponse(
        filename=filename,
        scanner_used=scanner_used,
        findings_count=len(findings_out),
        findings=findings_out,
        audit_log_id=scan_audit.id,
    )


@router.post("/nhi/{nhi_id}/rotate", response_model=RotateResponse)
def rotate_nhi_secret(
    nhi_id: str,
    ttl_days: int = Query(default=90, ge=1, le=365, description="Новый срок жизни в днях"),
    actor: str = Query(default="secops-operator", description="Инициатор ротации"),
    db: Session = Depends(get_db),
) -> RotateResponse:
    """Simulate secure token/key rotation, recalculate risk score, and write to audit log."""
    nhi = db.query(NonHumanIdentity).filter(NonHumanIdentity.id == nhi_id).first()
    if nhi is None:
        raise HTTPException(status_code=404, detail=f"NHI with id '{nhi_id}' not found.")

    now = _utcnow()
    previous_score = nhi.risk_score
    new_token_suffix = secrets.token_hex(4)
    new_preview = f"rot_{secrets.token_hex(2)}****{new_token_suffix}"

    nhi.created_at = now
    nhi.last_used_at = now
    nhi.expires_at = now + timedelta(days=ttl_days)
    nhi.is_hardcoded = False
    nhi.status = "rotated"
    nhi.secret_preview = new_preview

    apply_risk_assessment(nhi, now=now)

    audit_entry = AuditLog(
        timestamp=now,
        event_type="ROTATION",
        nhi_id=nhi.id,
        nhi_name=nhi.name,
        actor=actor,
        source=nhi.source,
        risk_score_snapshot=nhi.risk_score,
        details=(
            f"Выполнена безопасная ротация секрета '{nhi.name}' ({nhi.nhi_type}). "
            f"Установлен TTL={ttl_days} дн. (до {nhi.expires_at.strftime('%Y-%m-%d')}). "
            f"Risk Score изменён: {previous_score} -> {nhi.risk_score} ({nhi.risk_level})."
        ),
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(nhi)
    db.refresh(audit_entry)

    return RotateResponse(
        id=nhi.id,
        name=nhi.name,
        status=nhi.status,
        previous_risk_score=previous_score,
        new_risk_score=nhi.risk_score,
        new_risk_level=RiskLevel(nhi.risk_level),
        new_expires_at=nhi.expires_at,
        secret_preview=new_preview,
        audit_log_id=audit_entry.id,
        message=f"Секрет '{nhi.name}' успешно ротирован; новый риск: {nhi.risk_level}.",
    )


@router.get("/audit-log", response_model=AuditLogListResponse)
def get_audit_log(
    event_type: str | None = Query(default=None, description="Фильтр по типу события"),
    nhi_id: str | None = Query(default=None, description="Фильтр по ID идентичности"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """Return immutable audit log entries for FSTEC #117 / GOST R 57580.1 compliance."""
    query = db.query(AuditLog)
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)
    if nhi_id:
        query = query.filter(AuditLog.nhi_id == nhi_id)

    total = query.count()
    items = (
        query.order_by(desc(AuditLog.timestamp))
        .offset(offset)
        .limit(limit)
        .all()
    )
    return AuditLogListResponse(
        total=total,
        items=[AuditLogResponse.model_validate(item) for item in items],
    )


@router.get("/compliance/report")
def export_compliance_report(
    format: str = Query(default="html", pattern="^(json|csv|html)$"),
    db: Session = Depends(get_db),
) -> Response:
    """Export a summary compliance report (FSTEC #117 / GOST R 57580.1) in JSON, CSV, or HTML."""
    now = _utcnow()
    nhi_items = db.query(NonHumanIdentity).order_by(desc(NonHumanIdentity.risk_score)).all()
    audit_items = db.query(AuditLog).order_by(desc(AuditLog.timestamp)).limit(100).all()

    total = len(nhi_items)
    critical_count = sum(1 for i in nhi_items if i.risk_level == RiskLevel.CRITICAL.value)
    high_count = sum(1 for i in nhi_items if i.risk_level == RiskLevel.HIGH.value)
    eternal_count = sum(1 for i in nhi_items if i.expires_at is None)
    orphan_count = sum(1 for i in nhi_items if not i.owner)

    if format == "json":
        payload = {
            "report_title": "Отчёт по контролю нечеловеческих идентичностей (NHI Governance)",
            "compliance_standard": "ФСТЭК № 117 / ГОСТ Р 57580.1",
            "generated_at": now.isoformat(),
            "summary": {
                "total_nhi": total,
                "critical": critical_count,
                "high": high_count,
                "eternal_secrets": eternal_count,
                "orphan_keys": orphan_count,
            },
            "identities": [
                {
                    "id": i.id,
                    "name": i.name,
                    "type": i.nhi_type,
                    "source": i.source,
                    "owner": i.owner,
                    "permissions": i.permissions,
                    "risk_score": i.risk_score,
                    "risk_level": i.risk_level,
                    "expires_at": i.expires_at.isoformat() if i.expires_at else None,
                    "status": i.status,
                }
                for i in nhi_items
            ],
            "recent_audit_events": [
                {
                    "timestamp": a.timestamp.isoformat(),
                    "event_type": a.event_type,
                    "nhi_name": a.nhi_name,
                    "actor": a.actor,
                    "details": a.details,
                }
                for a in audit_items
            ],
        }
        return Response(
            content=json.dumps(payload, ensure_ascii=False, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": 'attachment; filename="nhi_compliance_report.json"'
            },
        )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "ID",
                "Name",
                "Type",
                "Source",
                "Owner",
                "Permissions",
                "Risk Score",
                "Risk Level",
                "Expires At",
                "Status",
            ]
        )
        for i in nhi_items:
            writer.writerow(
                [
                    i.id,
                    i.name,
                    i.nhi_type,
                    i.source,
                    i.owner or "ORPHAN",
                    "; ".join(i.permissions or []),
                    i.risk_score,
                    i.risk_level,
                    i.expires_at.strftime("%Y-%m-%d") if i.expires_at else "NEVER",
                    i.status,
                ]
            )
        return Response(
            content=buf.getvalue().encode("utf-8-sig"),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="nhi_compliance_report.csv"'
            },
        )

    rows_html = "".join(
        f"<tr><td>{i.name}</td><td>{i.nhi_type}</td><td>{i.source}</td>"
        f"<td>{i.owner or '<em>ORPHAN</em>'}</td><td>{', '.join(i.permissions or [])}</td>"
        f"<td><b>{i.risk_score}</b> ({i.risk_level})</td>"
        f"<td>{i.expires_at.strftime('%Y-%m-%d') if i.expires_at else 'Вечный'}</td></tr>"
        for i in nhi_items
    )
    html_doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<title>Отчёт ФСТЭК № 117 / ГОСТ Р 57580.1 — NHI Governance</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 32px; color: #0f172a; }}
  h1 {{ margin-bottom: 4px; }}
  .meta {{ color: #475569; margin-bottom: 24px; }}
  .kpi {{ display: flex; gap: 16px; margin-bottom: 24px; }}
  .card {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 16px; min-width: 140px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }}
  th {{ background: #f1f5f9; }}
</style>
</head>
<body>
  <h1>Отчёт по контролю нечеловеческих идентичностей (NHI)</h1>
  <div class="meta">Стандарт: ФСТЭК № 117 / ГОСТ Р 57580.1 &bull; Сформирован: {now.strftime('%Y-%m-%d %H:%M UTC')}</div>
  <div class="kpi">
    <div class="card"><div>Всего NHI</div><h2>{total}</h2></div>
    <div class="card"><div>Critical</div><h2>{critical_count}</h2></div>
    <div class="card"><div>High</div><h2>{high_count}</h2></div>
    <div class="card"><div>Вечные секреты</div><h2>{eternal_count}</h2></div>
    <div class="card"><div>Сиротские ключи</div><h2>{orphan_count}</h2></div>
  </div>
  <table>
    <thead><tr><th>Имя</th><th>Тип</th><th>Источник</th><th>Владелец</th><th>Права</th><th>Риск</th><th>TTL</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
</body>
</html>"""
    return Response(
        content=html_doc,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="nhi_compliance_report.html"'
        },
    )
