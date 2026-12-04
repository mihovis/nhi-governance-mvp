"""Integration tests for FastAPI REST endpoints."""

from tests.conftest import SyncASGIClient


def test_list_nhi_and_filters(client: SyncASGIClient) -> None:
    resp = client.get("/api/nhi")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 28

    crit = client.get("/api/nhi", params={"risk_level": "Critical"})
    assert crit.status_code == 200
    assert crit.json()["total"] > 0
    assert all(item["risk_level"] == "Critical" for item in crit.json()["items"])

    k8s = client.get("/api/nhi", params={"source": "Kubernetes", "nhi_type": "SERVICE_ACCOUNT"})
    assert k8s.status_code == 200
    assert all(
        item["source"] == "Kubernetes" and item["nhi_type"] == "SERVICE_ACCOUNT"
        for item in k8s.json()["items"]
    )


def test_stats_endpoint(client: SyncASGIClient) -> None:
    resp = client.get("/api/stats")
    assert resp.status_code == 200
    stats = resp.json()
    assert stats["total_nhi"] == 28
    assert stats["over_permissioned_count"] > 0
    assert stats["eternal_secrets_count"] > 0
    assert stats["orphan_keys_count"] > 0
    assert 0 <= stats["over_permissioned_pct"] <= 100


def test_scan_upload_and_rotate_and_audit_log(client: SyncASGIClient) -> None:
    env_bytes = b"PROD_GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz1234567890\n"
    scan_resp = client.post(
        "/api/scan/upload",
        files={"file": (".env.production", env_bytes, "text/plain")},
    )
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    assert scan_data["findings_count"] == 1
    nhi_id = scan_data["findings"][0]["nhi_id"]
    assert nhi_id is not None

    # Rotate the newly discovered NHI
    rot_resp = client.post(f"/api/nhi/{nhi_id}/rotate", params={"ttl_days": 60})
    assert rot_resp.status_code == 200
    rot_data = rot_resp.json()
    assert rot_data["status"] == "rotated"
    assert rot_data["new_risk_score"] < rot_data["previous_risk_score"]

    # Verify audit log contains both SCAN_FINDING and ROTATION
    audit_resp = client.get("/api/audit-log", params={"nhi_id": nhi_id})
    assert audit_resp.status_code == 200
    events = [item["event_type"] for item in audit_resp.json()["items"]]
    assert "ROTATION" in events
    assert "SCAN_FINDING" in events


def test_ui_and_compliance_report_export(client: SyncASGIClient) -> None:
    ui_resp = client.get("/")
    assert ui_resp.status_code == 200
    assert "NHI Governance" in ui_resp.text

    js_resp = client.get("/static/app.js")
    assert js_resp.status_code == 200
    assert "renderDependencyGraph" in js_resp.text

    for fmt, expected_ct in (
        ("json", "application/json"),
        ("csv", "text/csv"),
        ("html", "text/html"),
    ):
        rep = client.get("/api/compliance/report", params={"format": fmt})
        assert rep.status_code == 200
        assert expected_ct in rep.headers["content-type"]

