from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.finance import Customer, Invoice, InvoiceItem
from app.models.identity import (
    Organization,
    OrganizationMember,
    Permission,
    Role,
    RolePermission,
    User,
)
from app.models.security import (
    AuditLog,
    ComplianceControl,
    RiskRegister,
    SecurityAlert,
    SecurityEvent,
    SecurityIncident,
    ThreatRegister,
    Vulnerability,
)
from app.monitoring.logger import append_jsonl_event
from app.security.crypto import encrypt_sensitive_value, hash_password


PERMISSIONS_CATALOG = [
    ("customers:read", "customers", "read", "View organization customers"),
    ("customers:write", "customers", "write", "Create and update organization customers"),
    ("invoices:read", "invoices", "read", "View organization invoices"),
    ("invoices:write", "invoices", "write", "Create and update invoices"),
    ("invoices:delete", "invoices", "delete", "Delete draft or cancelled invoices"),
    ("reports:read", "reports", "read", "View GST and financial reports"),
    ("users:read", "users", "read", "View organization members"),
    ("users:manage", "users", "manage", "Invite members and modify member roles"),
    ("roles:manage", "roles", "manage", "Audit and manage role permissions"),
    ("security:read", "security", "read", "View SOC events, alerts, audit logs, and cloud posture"),
    ("security:manage", "security", "manage", "Manage security alerts, incidents, and scans"),
    ("compliance:read", "compliance", "read", "View compliance controls, risks, and STRIDE threats"),
    ("organizations:manage", "organizations", "manage", "Manage organization settings"),
]

ROLE_MATRIX = {
    "org_admin": [p[0] for p in PERMISSIONS_CATALOG],
    "security_analyst": [
        "customers:read",
        "invoices:read",
        "reports:read",
        "users:read",
        "security:read",
        "security:manage",
        "compliance:read",
    ],
    "finance_manager": [
        "customers:read",
        "customers:write",
        "invoices:read",
        "invoices:write",
        "invoices:delete",
        "reports:read",
    ],
    "employee": [
        "customers:read",
        "invoices:read",
        "invoices:write",
        "reports:read",
    ],
}


def mask_gstin(gstin: str) -> str:
    if len(gstin) < 6:
        return "***"
    return f"{gstin[:2]}***********{gstin[-3:]}"


def ensure_rbac_seeded(db: Session) -> dict[str, Role]:
    perm_map: dict[str, Permission] = {}
    for code, resource, action, desc in PERMISSIONS_CATALOG:
        perm = db.scalar(select(Permission).where(Permission.code == code))
        if not perm:
            perm = Permission(code=code, resource=resource, action=action, description=desc)
            db.add(perm)
            db.flush()
        perm_map[code] = perm

    role_map: dict[str, Role] = {}
    role_descriptions = {
        "org_admin": "Organization administrator with full tenant governance and user management",
        "security_analyst": "SOC analyst with read/manage access to security monitoring, incidents, and compliance",
        "finance_manager": "Finance lead authorized for full invoicing, customer, and GST reporting workflows",
        "employee": "Standard finance operator with invoice creation and read access (no admin/SOC mutation)",
    }

    for role_name, perm_codes in ROLE_MATRIX.items():
        role = db.scalar(select(Role).where(Role.name == role_name))
        if not role:
            role = Role(name=role_name, description=role_descriptions[role_name], is_system=True)
            db.add(role)
            db.flush()
        role_map[role_name] = role

        existing_perm_ids = set(
            db.scalars(select(RolePermission.permission_id).where(RolePermission.role_id == role.id)).all()
        )
        for code in perm_codes:
            p = perm_map[code]
            if p.id not in existing_perm_ids:
                db.add(RolePermission(role_id=role.id, permission_id=p.id))
    db.flush()
    return role_map


def seed_demo_data(db: Session) -> None:
    role_map = ensure_rbac_seeded(db)

    # Check if demo organization already exists
    existing_org = db.scalar(select(Organization).where(Organization.slug == "vanguard-fintech"))
    if existing_org:
        return

    org1_gstin = "27AABCV1234F1Z5"
    org2_gstin = "29AABCM9876K1Z2"
    org1 = Organization(
        name="Vanguard FinTech Solutions Pvt Ltd",
        slug="vanguard-fintech",
        gstin_encrypted=encrypt_sensitive_value(org1_gstin),
        gstin_masked=mask_gstin(org1_gstin),
        industry="B2B Financial & Tax Automation",
        country="India",
    )
    org2 = Organization(
        name="Meridian Tax Advisors LLP",
        slug="meridian-tax",
        gstin_encrypted=encrypt_sensitive_value(org2_gstin),
        gstin_masked=mask_gstin(org2_gstin),
        industry="Corporate Advisory",
        country="India",
    )
    db.add_all([org1, org2])
    db.flush()

    # Demo users (synthetic passwords for local demonstration only)
    demo_users_spec = [
        ("admin@vanguardfintech.demo", "Aarav Sharma", "ClearShield#Admin2026!", org1, "org_admin"),
        ("analyst@vanguardfintech.demo", "Priya Nair", "ClearShield#Soc2026!", org1, "security_analyst"),
        ("employee@vanguardfintech.demo", "Rohan Verma", "ClearShield#User2026!", org1, "employee"),
        ("owner@meridiantax.demo", "Neha Kulkarni", "ClearShield#Tenant2!", org2, "org_admin"),
    ]

    users_by_email: dict[str, User] = {}
    for email, full_name, raw_pw, org, role_name in demo_users_spec:
        user = User(
            email=email,
            full_name=full_name,
            password_hash=hash_password(raw_pw),
            is_active=True,
            is_platform_admin=(role_name == "org_admin" and org.id == org1.id),
        )
        db.add(user)
        db.flush()
        db.add(
            OrganizationMember(
                organization_id=org.id,
                user_id=user.id,
                role_id=role_map[role_name].id,
                status="active",
            )
        )
        users_by_email[email] = user

    admin_user = users_by_email["admin@vanguardfintech.demo"]
    analyst_user = users_by_email["analyst@vanguardfintech.demo"]
    emp_user = users_by_email["employee@vanguardfintech.demo"]
    meridian_user = users_by_email["owner@meridiantax.demo"]

    # Synthetic Customers for Org 1
    customers_spec = [
        ("Helios Logistics Pvt Ltd", "billing@helioslogistics.demo", "+91-9820011223", "27AAACH4521M1Z8", "27", "Andheri East, Mumbai, MH"),
        ("Kaveri Precision Manufacturing", "ap@kaveriprecision.demo", "+91-9845099881", "29AAACK7712N1Z4", "29", "Peenya Industrial Area, Bengaluru, KA"),
        ("Deccan Cloud Retail Ltd", "finance@deccanretail.demo", "+91-9811133445", "27AAACD3319P1Z1", "27", "Baner Road, Pune, MH"),
    ]
    org1_customers: list[Customer] = []
    for name, email, phone, gstin, state_code, addr in customers_spec:
        c = Customer(
            tenant_id=org1.id,
            created_by_user_id=admin_user.id,
            name=name,
            email=email,
            phone=phone,
            gstin_encrypted=encrypt_sensitive_value(gstin),
            gstin_masked=mask_gstin(gstin),
            state_code=state_code,
            billing_address=addr,
        )
        db.add(c)
        org1_customers.append(c)

    # Secondary tenant customer (isolated from Org 1)
    m_cust_gstin = "29AAACM8811Q1Z9"
    m_customer = Customer(
        tenant_id=org2.id,
        created_by_user_id=meridian_user.id,
        name="Zenith BioLabs India",
        email="accounts@zenithbiolabs.demo",
        phone="+91-9900122334",
        gstin_encrypted=encrypt_sensitive_value(m_cust_gstin),
        gstin_masked=mask_gstin(m_cust_gstin),
        state_code="29",
        billing_address="Whitefield, Bengaluru, KA",
    )
    db.add(m_customer)
    db.flush()

    today = date.today()
    invoices_spec = [
        (org1.id, org1_customers[0], admin_user.id, "INV-2026-001", today - timedelta(days=20), today + timedelta(days=10), "paid", "intra_state", [
            ("Enterprise GST Reconciliation Suite", "998314", Decimal("1"), Decimal("120000.00"), Decimal("18.00")),
            ("Automated e-Invoicing Connector", "998315", Decimal("1"), Decimal("45000.00"), Decimal("18.00")),
        ]),
        (org1.id, org1_customers[1], emp_user.id, "INV-2026-002", today - timedelta(days=12), today + timedelta(days=18), "issued", "inter_state", [
            ("Quarterly Tax Compliance Audit Package", "998221", Decimal("2"), Decimal("55000.00"), Decimal("18.00")),
        ]),
        (org1.id, org1_customers[2], emp_user.id, "INV-2026-003", today - timedelta(days=5), today + timedelta(days=25), "issued", "intra_state", [
            ("POS Tax Engine API Tier", "998313", Decimal("3"), Decimal("18000.00"), Decimal("12.00")),
        ]),
        (org2.id, m_customer, meridian_user.id, "MRD-2026-101", today - timedelta(days=7), today + timedelta(days=23), "issued", "intra_state", [
            ("Isolated Tenant Advisory Retainer", "998222", Decimal("1"), Decimal("95000.00"), Decimal("18.00")),
        ]),
    ]

    for tenant_id, customer, creator_id, inv_num, issue_dt, due_dt, status_val, supply_type, lines in invoices_spec:
        subtotal = Decimal("0.00")
        cgst = Decimal("0.00")
        sgst = Decimal("0.00")
        igst = Decimal("0.00")
        inv = Invoice(
            tenant_id=tenant_id,
            customer_id=customer.id,
            created_by_user_id=creator_id,
            invoice_number=inv_num,
            issue_date=issue_dt,
            due_date=due_dt,
            status=status_val,
            supply_type=supply_type,
        )
        db.add(inv)
        db.flush()

        for idx, (desc, hsn, qty, price, rate) in enumerate(lines, start=1):
            base_amt = (qty * price).quantize(Decimal("0.01"))
            tax_amt = (base_amt * rate / Decimal("100")).quantize(Decimal("0.01"))
            subtotal += base_amt
            if supply_type == "intra_state":
                half_tax = (tax_amt / Decimal("2")).quantize(Decimal("0.01"))
                cgst += half_tax
                sgst += tax_amt - half_tax
            else:
                igst += tax_amt
            db.add(
                InvoiceItem(
                    tenant_id=tenant_id,
                    invoice_id=inv.id,
                    line_order=idx,
                    description=desc,
                    hsn_sac_code=hsn,
                    quantity=qty,
                    unit_price=price,
                    gst_rate=rate,
                    line_total=(base_amt + tax_amt).quantize(Decimal("0.01")),
                )
            )
        inv.subtotal = subtotal
        inv.cgst_amount = cgst
        inv.sgst_amount = sgst
        inv.igst_amount = igst
        inv.total_amount = subtotal + cgst + sgst + igst

    # Sample security events, alert, and incident for SOC visibility
    now = datetime.now(timezone.utc)
    sample_events = [
        ("auth.login_success", "authentication", "low", "127.0.0.1", "/api/v1/auth/login", "Seeded baseline admin login recorded", admin_user.id, now - timedelta(hours=3)),
        ("auth.login_failed", "authentication", "medium", "198.51.100.42", "/api/v1/auth/login", "Simulated invalid credential attempt for analyst account", analyst_user.id, now - timedelta(minutes=45)),
        ("authz.permission_denied", "authorization", "high", "198.51.100.42", "/api/v1/users/members", "Blocked employee attempt to access organization user management", emp_user.id, now - timedelta(minutes=30)),
        ("tenant.cross_tenant_access_attempt", "tenant_isolation", "critical", "203.0.113.19", "/api/v1/invoices/isolated", "Blocked simulated IDOR probe against Meridian Tax tenant record", emp_user.id, now - timedelta(minutes=15)),
    ]
    for ev_type, cat, sev, ip, ep, msg, uid, ts in sample_events:
        ev = SecurityEvent(
            tenant_id=org1.id,
            user_id=uid,
            event_type=ev_type,
            category=cat,
            severity=sev,
            source_ip=ip,
            endpoint=ep,
            message=msg,
            metadata_json={"seeded": True},
            occurred_at=ts,
        )
        db.add(ev)
        db.flush()
        append_jsonl_event(
            {
                "event_id": str(ev.id),
                "timestamp": ts.isoformat(),
                "tenant_id": str(org1.id),
                "user_id": str(uid),
                "event_type": ev_type,
                "category": cat,
                "severity": sev,
                "source_ip": ip,
                "endpoint": ep,
                "message": msg,
                "metadata": {"seeded": True},
            }
        )

    sample_alert = SecurityAlert(
        tenant_id=org1.id,
        rule_name="cross_tenant_access_attempt",
        title="Cross-Tenant Resource Probe Detected",
        description="Simulated IDOR attempt targeting Meridian Tax Advisors invoice ID was blocked by tenant ownership enforcement.",
        severity="critical",
        status="open",
        source_ip="203.0.113.19",
        target_user_id=emp_user.id,
        evidence={"blocked_status": 404, "target_tenant": "meridian-tax"},
    )
    db.add(sample_alert)
    db.flush()

    db.add(
        SecurityIncident(
            tenant_id=org1.id,
            alert_id=sample_alert.id,
            assigned_to_user_id=analyst_user.id,
            title="Simulated Cross-Tenant IDOR Probe Investigation",
            summary="Analyst reviewing blocked IDOR attempt from internal workstation simulation.",
            severity="critical",
            status="investigating",
            ir_phase="Analysis",
            containment_notes="Session monitored; tenant isolation verified intact.",
        )
    )

    db.add(
        AuditLog(
            tenant_id=org1.id,
            actor_user_id=admin_user.id,
            action="organization.seeded",
            resource_type="organization",
            resource_id=str(org1.id),
            outcome="success",
            ip_address="127.0.0.1",
            details={"organization": org1.name},
        )
    )

    # OWASP Vulnerability Assessment Baseline
    vulns = [
        ("OWASP-A01", "Broken Object Level Authorization (BOLA / IDOR)", "API1:2023 / A01:2021", "critical", "remediated",
         "Authenticated user in Org A requests /api/v1/invoices/{org_b_invoice_id}.",
         "Server enforces tenant_id ownership and returns HTTP 404 without leaking record existence.",
         "Verified via pytest test_cross_tenant_invoice_access_blocked: returned 404 and logged critical SOC alert.",
         "Mandatory verify_tenant_ownership() guard on every object-level endpoint."),
        ("OWASP-A02", "Cryptographic Failures & Plaintext Secrets", "A02:2021", "high", "remediated",
         "Attacker inspects database dump for passwords, TOTP secrets, or GSTIN identifiers.",
         "Passwords hashed with Argon2id; TOTP secrets and GSTIN fields encrypted with Fernet authenticated encryption.",
         "Verified DB columns store $argon2id$ hashes and Fernet tokens; API exposes only masked GSTIN.",
         "Argon2id password hashing + Fernet field encryption + SHA-256 hashed session/recovery tokens."),
        ("OWASP-A03", "SQL Injection & Input Tampering", "A03:2021", "critical", "remediated",
         "Client submits `' OR 1=1 --` in invoice search or email/GSTIN fields.",
         "SQLAlchemy parameterized queries and Pydantic regex/length validation reject or safely bind input.",
         "Verified via pytest test_sql_injection_payload_handled: no DB error or data leakage.",
         "Strict ORM parameterization and Pydantic StrictModel schemas."),
        ("OWASP-A05", "Cross-Site Request Forgery (CSRF) & Missing Headers", "A05:2021", "high", "remediated",
         "Malicious third-party origin submits POST /api/v1/invoices using victim cookie without X-CSRF-Token.",
         "Middleware and auth dependency reject state-changing request lacking matching X-CSRF-Token.",
         "Verified via pytest test_csrf_protection_blocks_missing_token: returned HTTP 403.",
         "Double-submit CSRF token bound to server session hash + SameSite=Lax + CSP/X-Frame-Options headers."),
        ("OWASP-A07", "Authentication Brute-Force & Session Fixation", "A07:2021", "high", "remediated",
         "Attacker sends rapid failed logins or attempts to reuse pre-auth session token.",
         "Rate limiter returns HTTP 429, account locks after 5 failures, and sessions rotate on login/MFA.",
         "Verified via pytest test_rate_limiting_and_lockout and test_session_rotation_on_login.",
         "Sliding-window rate limiter, Argon2id, progressive lockout, and session ID rotation."),
        ("OWASP-API3", "Mass Assignment (BOPLA)", "API3:2023", "high", "remediated",
         "User injects extra JSON fields such as `is_platform_admin: true` or `tenant_id` during registration/update.",
         "Pydantic extra='forbid' rejects unexpected fields with HTTP 422.",
         "Verified via pytest test_mass_assignment_rejected.",
         "StrictModel(extra='forbid') across all request schemas."),
    ]
    for code, title, cat, sev, st, scenario, expected, actual, rem in vulns:
        db.add(
            Vulnerability(
                tenant_id=org1.id,
                code=code,
                title=title,
                category=cat,
                severity=sev,
                status=st,
                attack_scenario=scenario,
                expected_behavior=expected,
                actual_result=actual,
                remediation=rem,
            )
        )

    # Compliance Controls (ISO 27001, SOC 2, Indian DPDP Act)
    controls = [
        ("ISO 27001", "A.5.15", "Access Control & Least Privilege", "Access Control", "implemented", "RBAC permission matrix + server-side membership checks enforced on all routes.", "org_admin"),
        ("ISO 27001", "A.8.15", "Logging & Security Event Monitoring", "Logging & Monitoring", "implemented", "Structured JSONL logs + PostgreSQL security_events & audit_logs tables.", "security_analyst"),
        ("ISO 27001", "A.5.24", "Information Security Incident Management", "Incident Management", "implemented", "6-phase IR workflow (Detection -> Lessons Learned) backed by security_incidents.", "security_analyst"),
        ("ISO 27001", "A.8.24", "Use of Cryptography", "Information Protection", "implemented", "Argon2id password hashing and Fernet AES-128-CBC + HMAC-SHA256 field encryption.", "org_admin"),
        ("SOC 2", "CC6.1", "Logical Access Security", "Security", "implemented", "Server-side sessions, TOTP MFA with recovery codes, and tenant isolation.", "org_admin"),
        ("SOC 2", "CC7.2", "Anomaly & Threat Detection", "Security", "implemented", "Real-time correlation engine evaluating brute-force, IDOR, and escalation rules.", "security_analyst"),
        ("SOC 2", "PI1.4", "Processing Integrity in Tax Calculations", "Processing Integrity", "implemented", "Server-side GST CGST/SGST/IGST computation using Decimal arithmetic.", "finance_manager"),
        ("SOC 2", "C1.1", "Confidentiality of Financial & Tax Identifiers", "Confidentiality", "implemented", "GSTIN encrypted at rest and masked in API responses.", "org_admin"),
        ("Indian DPDP Act", "Sec. 4-5", "Purpose Limitation & Data Minimization", "Personal Data Protection", "implemented", "Only business-required customer billing fields collected; masked GSTIN exposure.", "org_admin"),
        ("Indian DPDP Act", "Sec. 8(5)", "Reasonable Security Safeguards", "Access Restrictions", "implemented", "RBAC, Argon2id, encrypted PII fields, CSRF/XSS/SQLi protections.", "security_analyst"),
        ("Indian DPDP Act", "Sec. 8(6)", "Personal Data Breach Response Readiness", "Breach Response", "implemented", "Automated alert correlation and incident containment/eradication workflow.", "security_analyst"),
    ]
    for fw, cid, title, dom, st, ev, owner in controls:
        db.add(
            ComplianceControl(
                tenant_id=org1.id,
                framework=fw,
                control_id=cid,
                title=title,
                domain=dom,
                implementation_status=st,
                evidence_summary=ev,
                owner_role=owner,
            )
        )

    # Risk Register
    risks = [
        ("RSK-001", "Cross-Tenant Financial Data Leakage (IDOR)", "PostgreSQL invoices/customers", 2, 5, "Medium", "Strict tenant_id scoping + verify_tenant_ownership() + automated IDOR tests.", "mitigated"),
        ("RSK-002", "Credential Stuffing / Brute-Force Account Takeover", "Authentication API", 3, 5, "Medium", "Per-IP rate limits, Argon2id, 5-attempt lockout, TOTP MFA, SOC alerts.", "mitigated"),
        ("RSK-003", "Privilege Escalation via Role Tampering", "RBAC & Member Endpoints", 2, 5, "Medium", "Server-side role verification, extra='forbid' schemas, escalation alerting.", "mitigated"),
        ("RSK-004", "Plaintext Exposure of Customer GSTIN / MFA Secrets", "Database Storage", 1, 5, "Low", "Fernet authenticated encryption at rest and masked response DTOs.", "mitigated"),
    ]
    for rcode, title, asset, lik, imp, rating, mit, st in risks:
        db.add(
            RiskRegister(
                tenant_id=org1.id,
                risk_code=rcode,
                title=title,
                asset=asset,
                likelihood=lik,
                impact=imp,
                risk_rating=rating,
                mitigation_plan=mit,
                status=st,
            )
        )

    # STRIDE Threat Model Register
    threats = [
        ("Spoofing", "Attacker impersonates a legitimate finance admin via stolen or guessed password.", "Authentication & Session Store", "Automated credential stuffing against /api/v1/auth/login.", "Medium", "High", "High", "Argon2id hashing, TOTP MFA, session rotation, rate limiting, account lockout."),
        ("Tampering", "Malicious user alters invoice GST tax totals or tampers with client-supplied tenant_id.", "Invoice API & Multi-Tenant Context", "Modifying JSON payload total_amount or injecting tenant_id.", "Medium", "High", "High", "Server-side Decimal GST calculation, StrictModel(extra='forbid'), server-resolved session active_tenant_id."),
        ("Repudiation", "Insider denies deleting an invoice or modifying a user's RBAC role.", "Audit Trail & Financial Ledger", "Disputing administrative or financial mutations.", "Low", "Medium", "Medium", "Immutable UTC audit_logs capturing actor_user_id, IP, action, resource_id, and JSON diff."),
        ("Information Disclosure", "Unauthorized cross-tenant read of another organization's invoices or GSTIN.", "Customer & Invoice Tables", "Enumerating UUIDs on GET /api/v1/invoices/{id}.", "Medium", "Critical", "High", "Tenant ownership enforcement returning 404 + Fernet encryption + GSTIN masking."),
        ("Denial of Service", "Flooding login or report endpoints to exhaust Argon2id CPU or DB connections.", "FastAPI & Auth Endpoints", "High-concurrency POST requests to /api/v1/auth/login.", "Medium", "Medium", "Medium", "Per-IP sliding window rate limiting (429 Retry-After) and connection pooling."),
        ("Elevation of Privilege", "Employee calls admin endpoints to assign themselves org_admin role.", "RBAC & User Management API", "Calling PUT /api/v1/users/members/{id}/role with employee session.", "Low", "Critical", "Medium", "Deny-by-default require_permission('users:manage') + SOC privilege escalation alert."),
    ]
    for cat, desc, asset, scen, lik, imp, rat, mit in threats:
        db.add(
            ThreatRegister(
                tenant_id=org1.id,
                stride_category=cat,
                threat_description=desc,
                affected_asset=asset,
                attack_scenario=scen,
                likelihood=lik,
                impact=imp,
                risk_rating=rat,
                mitigation=mit,
            )
        )

    db.commit()
