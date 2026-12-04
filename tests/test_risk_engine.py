"""Unit tests for the Risk & Compliance Engine."""

from datetime import datetime, timedelta

from app.engine.risk_engine import (
    evaluate_nhi_risk,
    is_permission_excessive,
    score_to_level,
)
from app.models.nhi import RiskLevel


def test_compliant_nhi_has_zero_score() -> None:
    now = datetime(2026, 12, 1, 12, 0, 0)
    res = evaluate_nhi_risk(
        permissions=["read-only"],
        created_at=now - timedelta(days=30),
        last_used_at=now - timedelta(days=1),
        expires_at=now + timedelta(days=60),
        owner="platform-team",
        is_hardcoded=False,
        now=now,
    )
    assert res.risk_score == 0
    assert res.risk_level == RiskLevel.LOW
    assert res.risk_factors == []
    assert not res.is_over_permissioned
    assert not res.is_eternal_secret
    assert not res.is_orphan_or_stale
    assert not res.is_hardcoded_leak


def test_over_permissioning_rule_adds_40_points() -> None:
    now = datetime(2026, 12, 1, 12, 0, 0)
    for perm in ("admin", "cluster-admin", "*", "write:all", "secrets:*"):
        assert is_permission_excessive(perm) is True
        res = evaluate_nhi_risk(
            permissions=[perm],
            created_at=now - timedelta(days=10),
            last_used_at=now,
            expires_at=now + timedelta(days=80),
            owner="secops",
            is_hardcoded=False,
            now=now,
        )
        assert res.risk_score == 40
        assert res.risk_level == RiskLevel.MEDIUM
        assert [f["rule_id"] for f in res.risk_factors] == ["OVER_PERMISSIONING"]


def test_eternal_secret_rule_none_and_over_365_days() -> None:
    now = datetime(2026, 12, 1, 12, 0, 0)
    # expires_at is None
    res_none = evaluate_nhi_risk(
        permissions=["read-only"],
        created_at=now,
        last_used_at=now,
        expires_at=None,
        owner="dev-team",
        now=now,
    )
    assert res_none.risk_score == 30
    assert res_none.is_eternal_secret
    assert [f["rule_id"] for f in res_none.risk_factors] == ["ETERNAL_SECRET"]

    # lifetime > 365 days
    res_long = evaluate_nhi_risk(
        permissions=["read-only"],
        created_at=now - timedelta(days=200),
        last_used_at=now,
        expires_at=now + timedelta(days=200),
        owner="dev-team",
        now=now,
    )
    assert res_long.risk_score == 30
    assert res_long.is_eternal_secret


def test_shadow_orphan_or_stale_key_adds_30_points() -> None:
    now = datetime(2026, 12, 1, 12, 0, 0)
    # owner is None
    res_orphan = evaluate_nhi_risk(
        permissions=["read-only"],
        created_at=now,
        last_used_at=now,
        expires_at=now + timedelta(days=90),
        owner=None,
        now=now,
    )
    assert res_orphan.risk_score == 30
    assert res_orphan.is_orphan_or_stale
    assert [f["rule_id"] for f in res_orphan.risk_factors] == ["SHADOW_ORPHAN_KEY"]

    # last_used_at > 90 days ago
    res_stale = evaluate_nhi_risk(
        permissions=["read-only"],
        created_at=now - timedelta(days=150),
        last_used_at=now - timedelta(days=95),
        expires_at=now + timedelta(days=90),
        owner="payments-team",
        now=now,
    )
    assert res_stale.risk_score == 30
    assert res_stale.is_orphan_or_stale


def test_hardcoded_code_leak_adds_50_points_and_caps_at_100() -> None:
    now = datetime(2026, 12, 1, 12, 0, 0)
    # Only code leak -> 50 (High)
    res_leak = evaluate_nhi_risk(
        permissions=["read-only"],
        created_at=now,
        last_used_at=now,
        expires_at=now + timedelta(days=30),
        owner="api-team",
        is_hardcoded=True,
        now=now,
    )
    assert res_leak.risk_score == 50
    assert res_leak.risk_level == RiskLevel.HIGH
    assert [f["rule_id"] for f in res_leak.risk_factors] == ["CODE_LEAK"]

    # All 4 rules triggered (40 + 30 + 30 + 50 = 150 -> capped at 100)
    res_max = evaluate_nhi_risk(
        permissions=["cluster-admin"],
        created_at=now - timedelta(days=300),
        last_used_at=now - timedelta(days=120),
        expires_at=None,
        owner=None,
        is_hardcoded=True,
        now=now,
    )
    assert res_max.risk_score == 100
    assert res_max.risk_level == RiskLevel.CRITICAL
    assert len(res_max.risk_factors) == 4
    assert len(res_max.recommendations) == 4


def test_score_to_level_boundaries() -> None:
    assert score_to_level(0) == RiskLevel.LOW
    assert score_to_level(24) == RiskLevel.LOW
    assert score_to_level(25) == RiskLevel.MEDIUM
    assert score_to_level(49) == RiskLevel.MEDIUM
    assert score_to_level(50) == RiskLevel.HIGH
    assert score_to_level(74) == RiskLevel.HIGH
    assert score_to_level(75) == RiskLevel.CRITICAL
    assert score_to_level(100) == RiskLevel.CRITICAL
