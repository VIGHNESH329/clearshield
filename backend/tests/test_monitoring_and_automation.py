from datetime import datetime, timedelta, timezone
import json

from app.automation.log_analyzer import DetectionThresholds, correlate_security_events
from app.automation.report_generator import generate_vulnerability_report
from app.core.config import get_settings


def _login(client, email: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return resp.cookies.get(get_settings().CSRF_COOKIE_NAME)


def test_brute_force_and_lockout_alert_generation(client):
    # Trigger 5 failed logins for employee account from same test IP
    for _ in range(5):
        r = client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@vanguardfintech.demo", "password": "WrongPassword!"},
            headers={"X-Forwarded-For": "198.51.100.99"},
        )
        assert r.status_code == 401

    # 6th attempt returns 423 Locked
    locked = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@vanguardfintech.demo", "password": "ClearShield#Soc2026!"},
        headers={"X-Forwarded-For": "198.51.100.99"},
    )
    assert locked.status_code == 423

    # Verify SOC admin sees brute-force alert
    _login(client, "admin@vanguardfintech.demo", "ClearShield#Admin2026!")
    alerts = client.get("/api/v1/security/alerts").json()
    assert any(a["rule_name"] == "brute_force_failed_logins" for a in alerts)


def test_incident_workflow_and_cloud_posture(client):
    csrf = _login(client, "admin@vanguardfintech.demo", "ClearShield#Admin2026!")

    created = client.post(
        "/api/v1/security/incidents",
        headers={"X-CSRF-Token": csrf},
        json={
            "title": "Simulated Credential Stuffing Response",
            "summary": "Investigating repeated login failures against analyst account.",
            "severity": "high",
        },
    )
    assert created.status_code == 201
    inc_id = created.json()["id"]
    assert created.json()["ir_phase"] == "Detection"

    updated = client.patch(
        f"/api/v1/security/incidents/{inc_id}",
        headers={"X-CSRF-Token": csrf},
        json={
            "status": "contained",
            "ir_phase": "Containment",
            "containment_notes": "Account lockout verified and active sessions audited.",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "contained"
    assert updated.json()["ir_phase"] == "Containment"

    posture = client.get("/api/v1/security/cloud-posture")
    assert posture.status_code == 200
    assert "LOCAL CLOUD SECURITY SIMULATION" in posture.json()["simulation_notice"]
    assert posture.json()["summary"]["total_checks"] >= 7


def test_python_automation_correlator_handles_10_failed_logins_and_malformed_lines(tmp_path):
    log_file = tmp_path / "sample_security.jsonl"
    base_time = datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)
    lines = []

    # 10 failed login events within 5 minutes from 203.0.113.55
    for idx in range(10):
        lines.append(
            json.dumps(
                {
                    "timestamp": (base_time + timedelta(seconds=idx * 20)).isoformat(),
                    "event_type": "auth.login_failed",
                    "severity": "medium",
                    "source_ip": "203.0.113.55",
                    "message": "Failed login attempt for finance@vanguardfintech.demo",
                }
            )
        )

    # Add malformed JSON line and missing-field record
    lines.append("{corrupted json line")
    lines.append(json.dumps({"timestamp": base_time.isoformat()}))

    # Add cross-tenant probe from same IP for multi-stage correlation
    lines.append(
        json.dumps(
            {
                "timestamp": (base_time + timedelta(minutes=4)).isoformat(),
                "event_type": "tenant.cross_tenant_access_attempt",
                "severity": "critical",
                "source_ip": "203.0.113.55",
                "message": "Probed foreign tenant invoice",
            }
        )
    )

    log_file.write_text("\n".join(lines), encoding="utf-8")

    thresholds = DetectionThresholds(brute_force_attempts=10, brute_force_window_minutes=5)
    result = correlate_security_events(log_file, thresholds=thresholds)

    assert result["total_valid_events"] == 11
    assert result["malformed_records_skipped"] == 2
    assert any(a["rule"] == "brute_force_detection" and a["severity"] == "high" for a in result["alerts"])
    assert any(a["rule"] == "multi_stage_intrusion_correlation" for a in result["alerts"])

    report_path = tmp_path / "vuln_report.json"
    report = generate_vulnerability_report(log_file, output_path=report_path, thresholds=thresholds)
    assert report_path.exists()
    assert report["log_correlation"]["alerts_generated"] >= 2
