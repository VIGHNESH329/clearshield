import io

from app.core.config import get_settings
from app.middleware.security import rate_limiter


def _login(client, email: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return resp.cookies.get(get_settings().CSRF_COOKIE_NAME)


def test_security_headers_present(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert "default-src 'self'" in resp.headers.get("content-security-policy", "")


def test_sql_injection_payload_handled_safely(client):
    _login(client, "admin@vanguardfintech.demo", "ClearShield#Admin2026!")
    resp = client.get("/api/v1/customers", params={"search": "' OR 1=1; DROP TABLE users; --"})
    assert resp.status_code == 200
    assert resp.json()["total"] == 0


def test_xss_input_and_strict_validation(client):
    csrf = _login(client, "admin@vanguardfintech.demo", "ClearShield#Admin2026!")
    # Invalid GSTIN pattern rejected
    bad_cust = client.post(
        "/api/v1/customers",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "<script>alert(1)</script>Vendor",
            "email": "xssvendor@synthetic.demo",
            "gstin": "<script>123</script>",
        },
    )
    assert bad_cust.status_code == 422


def test_mass_assignment_rejected(client):
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker@synthetic.demo",
            "full_name": "Attacker",
            "password": "Strong#Password2026",
            "is_platform_admin": True,
        },
    )
    assert resp.status_code == 422


def test_csrf_validation_blocks_missing_or_invalid_token(client):
    _login(client, "admin@vanguardfintech.demo", "ClearShield#Admin2026!")

    missing_csrf = client.post(
        "/api/v1/customers",
        json={"name": "No CSRF Ltd", "email": "nocsrf@synthetic.demo"},
    )
    assert missing_csrf.status_code == 403

    bad_csrf = client.post(
        "/api/v1/customers",
        headers={"X-CSRF-Token": "forged-token-value"},
        json={"name": "Bad CSRF Ltd", "email": "badcsrf@synthetic.demo"},
    )
    assert bad_csrf.status_code == 403


def test_invalid_file_upload_rejected(client):
    csrf = _login(client, "admin@vanguardfintech.demo", "ClearShield#Admin2026!")
    invoices = client.get("/api/v1/invoices").json()["items"]
    inv_id = invoices[0]["id"]

    # Reject executable/script disguised as .exe
    bad_ext = client.post(
        f"/api/v1/invoices/{inv_id}/attachment",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("malware.exe", io.BytesIO(b"MZ..."), "application/octet-stream")},
    )
    assert bad_ext.status_code == 400

    # Reject spoofed .pdf with non-PDF magic bytes
    spoofed_pdf = client.post(
        f"/api/v1/invoices/{inv_id}/attachment",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("fake.pdf", io.BytesIO(b"<script>alert(1)</script>"), "application/pdf")},
    )
    assert spoofed_pdf.status_code == 400

    # Accept genuine PDF header
    valid_pdf = client.post(
        f"/api/v1/invoices/{inv_id}/attachment",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("receipt.pdf", io.BytesIO(b"%PDF-1.4\n%Valid"), "application/pdf")},
    )
    assert valid_pdf.status_code == 200
    assert valid_pdf.json()["attachment_filename"].endswith("_receipt.pdf")


def test_rate_limiting_enforced(client):
    rate_limiter.reset()
    original_limit = get_settings().AUTH_RATE_LIMIT_PER_MINUTE
    get_settings().AUTH_RATE_LIMIT_PER_MINUTE = 3
    try:
        for _ in range(3):
            r = client.post("/api/v1/auth/login", json={"email": "nobody@synthetic.demo", "password": "bad"})
            assert r.status_code == 401
        blocked = client.post("/api/v1/auth/login", json={"email": "nobody@synthetic.demo", "password": "bad"})
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
    finally:
        get_settings().AUTH_RATE_LIMIT_PER_MINUTE = original_limit
        rate_limiter.reset()
