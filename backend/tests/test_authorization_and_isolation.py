from datetime import date

from app.core.config import get_settings


def _login(client, email: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return resp.cookies.get(get_settings().CSRF_COOKIE_NAME)


def test_employee_can_access_own_invoice_but_not_peer_invoice(client):
    # Admin creates an invoice in Vanguard FinTech
    admin_csrf = _login(client, "admin@vanguardfintech.demo", "ClearShield#Admin2026!")
    customers = client.get("/api/v1/customers").json()["items"]
    assert len(customers) >= 1
    cust_id = customers[0]["id"]

    inv_resp = client.post(
        "/api/v1/invoices",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "customer_id": cust_id,
            "invoice_number": "INV-ADMIN-OWN-001",
            "issue_date": str(date.today()),
            "due_date": str(date.today()),
            "supply_type": "intra_state",
            "status": "issued",
            "items": [
                {
                    "description": "Admin Compliance Audit",
                    "hsn_sac_code": "998314",
                    "quantity": "1",
                    "unit_price": "10000.00",
                    "gst_rate": "18.00",
                }
            ],
        },
    )
    assert inv_resp.status_code == 201
    admin_invoice_id = inv_resp.json()["id"]

    # Login as employee: can create and read own invoice, blocked from reading admin's invoice (BOLA)
    emp_csrf = _login(client, "employee@vanguardfintech.demo", "ClearShield#User2026!")
    emp_inv = client.post(
        "/api/v1/invoices",
        headers={"X-CSRF-Token": emp_csrf},
        json={
            "customer_id": cust_id,
            "invoice_number": "INV-EMP-OWN-001",
            "issue_date": str(date.today()),
            "due_date": str(date.today()),
            "supply_type": "intra_state",
            "status": "issued",
            "items": [
                {
                    "description": "Employee Filing Task",
                    "hsn_sac_code": "998314",
                    "quantity": "1",
                    "unit_price": "5000.00",
                    "gst_rate": "18.00",
                }
            ],
        },
    )
    assert emp_inv.status_code == 201
    emp_inv_id = emp_inv.json()["id"]

    own_read = client.get(f"/api/v1/invoices/{emp_inv_id}")
    assert own_read.status_code == 200

    peer_read = client.get(f"/api/v1/invoices/{admin_invoice_id}")
    assert peer_read.status_code == 403


def test_cross_tenant_invoice_access_blocked_and_logged(client):
    # Get Meridian Tax invoice ID as Meridian owner
    _login(client, "owner@meridiantax.demo", "ClearShield#Tenant2!")
    meridian_invoices = client.get("/api/v1/invoices").json()["items"]
    assert len(meridian_invoices) >= 1
    meridian_invoice_id = meridian_invoices[0]["id"]

    # Login as Vanguard FinTech admin and attempt IDOR against Meridian invoice
    _login(client, "admin@vanguardfintech.demo", "ClearShield#Admin2026!")
    idor_resp = client.get(f"/api/v1/invoices/{meridian_invoice_id}")
    assert idor_resp.status_code == 404

    # Verify SOC recorded cross-tenant probe event
    events = client.get("/api/v1/security/events?category=tenant_isolation").json()
    assert any(e["event_type"] == "tenant.cross_tenant_access_attempt" for e in events)


def test_unauthorized_admin_operations_and_role_modification_blocked(client):
    emp_csrf = _login(client, "employee@vanguardfintech.demo", "ClearShield#User2026!")
    me = client.get("/api/v1/auth/me").json()

    # Employee cannot view user management or security dashboard
    assert client.get("/api/v1/users/members").status_code == 403
    assert client.get("/api/v1/security/events").status_code == 403

    # Employee cannot escalate own role
    role_resp = client.put(
        f"/api/v1/users/members/{me['id']}/role",
        headers={"X-CSRF-Token": emp_csrf},
        json={"role_name": "org_admin"},
    )
    assert role_resp.status_code == 403

    # Even org_admin cannot self-modify role
    admin_csrf = _login(client, "admin@vanguardfintech.demo", "ClearShield#Admin2026!")
    admin_me = client.get("/api/v1/auth/me").json()
    self_mod = client.put(
        f"/api/v1/users/members/{admin_me['id']}/role",
        headers={"X-CSRF-Token": admin_csrf},
        json={"role_name": "employee"},
    )
    assert self_mod.status_code == 403
