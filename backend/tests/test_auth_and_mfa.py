from datetime import datetime, timedelta, timezone
import pyotp

from app.core.config import get_settings
from app.database.session import SessionLocal
from app.models.identity import Session as UserSession
from app.security.crypto import hash_token


def _login_and_get_csrf(client, email: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    csrf = resp.cookies.get(get_settings().CSRF_COOKIE_NAME)
    assert csrf
    return csrf


def test_valid_and_duplicate_registration(client):
    payload = {
        "email": "newfounder@synthetictax.demo",
        "full_name": "Kavya Menon",
        "password": "Strong#Password2026",
        "organization_name": "Synthetic Tax Corp",
    }
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 201
    data = resp.json()
    assert data["status"] == "authenticated"
    assert data["user"]["active_role"] == "org_admin"

    dup = client.post("/api/v1/auth/register", json=payload)
    assert dup.status_code == 409


def test_valid_and_invalid_login_with_session_rotation(client):
    bad = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@vanguardfintech.demo", "password": "WrongPassword!"},
    )
    assert bad.status_code == 401

    resp1 = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@vanguardfintech.demo", "password": "ClearShield#Admin2026!"},
    )
    assert resp1.status_code == 200
    cookie1 = client.cookies.get(get_settings().SESSION_COOKIE_NAME)
    assert cookie1

    resp2 = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@vanguardfintech.demo", "password": "ClearShield#Admin2026!"},
    )
    assert resp2.status_code == 200
    cookie2 = client.cookies.get(get_settings().SESSION_COOKIE_NAME)
    assert cookie2 != cookie1


def test_logout_invalidates_session(client):
    csrf = _login_and_get_csrf(client, "employee@vanguardfintech.demo", "ClearShield#User2026!")
    session_cookie = client.cookies.get(get_settings().SESSION_COOKIE_NAME)

    logout_resp = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout_resp.status_code == 200

    # Even if attacker replays old session cookie, server rejects it
    client.cookies.set(get_settings().SESSION_COOKIE_NAME, session_cookie)
    me_resp = client.get("/api/v1/auth/me")
    assert me_resp.status_code == 401


def test_session_expiration_enforced(client):
    _login_and_get_csrf(client, "employee@vanguardfintech.demo", "ClearShield#User2026!")
    raw_token = client.cookies.get(get_settings().SESSION_COOKIE_NAME)
    db = SessionLocal()
    try:
        sess = db.query(UserSession).filter(UserSession.token_hash == hash_token(raw_token)).one()
        sess.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.commit()
    finally:
        db.close()

    me_resp = client.get("/api/v1/auth/me")
    assert me_resp.status_code == 401
    assert "expired" in me_resp.json()["detail"].lower()


def test_mfa_totp_setup_and_verification(client):
    reg_payload = {
        "email": "mfatester@synthetictax.demo",
        "full_name": "MFA Tester",
        "password": "Strong#Password2026",
        "organization_name": "MFA Test Org",
    }
    r = client.post("/api/v1/auth/register", json=reg_payload)
    assert r.status_code == 201
    csrf = client.cookies.get(get_settings().CSRF_COOKIE_NAME)

    setup_resp = client.post("/api/v1/auth/mfa/setup", headers={"X-CSRF-Token": csrf})
    assert setup_resp.status_code == 200
    secret = setup_resp.json()["secret"]
    recovery_codes = setup_resp.json()["recovery_codes"]
    assert len(recovery_codes) == 8

    # Confirm setup using valid TOTP
    code = pyotp.TOTP(secret).now()
    verify_resp = client.post(
        "/api/v1/auth/mfa/verify",
        json={"code": code},
        headers={"X-CSRF-Token": csrf},
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["user"]["mfa_enabled"] is True

    # Logout and re-login: protected route must block until MFA is verified
    csrf2 = verify_resp.json()["user"]["csrf_token"]
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf2})

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "mfatester@synthetictax.demo", "password": "Strong#Password2026"},
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["mfa_required"] is True

    blocked = client.get("/api/v1/invoices")
    assert blocked.status_code == 403

    # Verify with single-use recovery code
    csrf3 = client.cookies.get(get_settings().CSRF_COOKIE_NAME)
    mfa_ok = client.post(
        "/api/v1/auth/mfa/verify",
        json={"code": recovery_codes[0]},
        headers={"X-CSRF-Token": csrf3},
    )
    assert mfa_ok.status_code == 200
    assert mfa_ok.json()["status"] == "authenticated"

    allowed = client.get("/api/v1/invoices")
    assert allowed.status_code == 200
