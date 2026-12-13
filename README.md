# ClearShield – Secure Financial & Tax Compliance Platform

**ClearShield** is a local-first, production-inspired multi-tenant financial & GST compliance SaaS security platform built as a technical engineering demonstration covering **Application Security**, **REST API Security**, **Local Cloud Security Simulation**, **SOC Monitoring & Incident Response**, **Python Security Automation**, and **Compliance & Threat Modelling**.

> **Environment & Compliance Disclaimer:**
> - **No AWS / Paid Cloud Required:** Runs 100% locally on Windows (Docker Compose or direct Python/Node processes). Cloud security posture checks and IAM audits are **local simulations** inspired by AWS concepts.
> - **Synthetic Data Only:** Uses fictional organizations (`Vanguard FinTech Solutions Pvt Ltd`, `Meridian Tax Advisors LLP`) and synthetic financial records. Not connected to ClearTax production or government GSTN APIs.
> - **Educational/Portfolio Simulation:** ISO 27001, SOC 2, and Indian DPDP Act control mappings illustrate engineering alignment and do not represent formal certification.

---

## Architecture Overview

```
Browser (React 18 + TypeScript + Tailwind + Recharts)
   │  HttpOnly Session Cookie + Double-Submit X-CSRF-Token
   ▼
Nginx Reverse Proxy (optional local boundary :8080, CSP/XFO/nosniff headers)
   │
   ▼
FastAPI REST API (/api/v1)
   ├── Security Middleware (CORS allow-list, TrustedHost, Sliding-Window Rate Limit, Security Headers)
   ├── Authentication & RBAC (Argon2id, SHA-256 Server Sessions, Session Rotation, TOTP MFA, Tenant Isolation)
   ├── Business Services (Multi-tenant Customers, GST Invoice Engine, Fernet Field Encryption, Magic-Byte Upload)
   ├── Local Cloud Posture Simulation (IAM audit, storage boundary, encryption & logging checks)
   └── SOC Monitoring & Correlation Engine (Centralized JSONL + PostgreSQL Events, Alerts, 6-Phase IR)
   │
   ▼
PostgreSQL 16 (Docker `backend_net internal: true`) / SQLite local fallback
```

---

## Quick Start (Without Docker – Windows Laptop)

### 1. Backend Setup & Migrations
```powershell
cd clearshield\backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
copy ..\.env.example .env
# Edit .env and set DATABASE_URL=sqlite:///./clearshield_local.db plus random SECRET_KEY & FIELD_ENCRYPTION_KEY
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend Setup
```powershell
cd clearshield\frontend
npm.cmd install
npm.cmd run dev
```
Open **http://localhost:5173** (API Swagger docs at **http://127.0.0.1:8000/docs**).

---

## Quick Start (With Docker Compose + PostgreSQL 16 + Nginx)

```powershell
cd clearshield
copy .env.example .env
docker compose up --build
```
- Nginx Reverse Proxy entrypoint: **http://localhost:8080**
- Frontend direct port: **http://localhost:5173**
- FastAPI direct port: **http://localhost:8000**
- PostgreSQL 16 runs on `backend_net` (`internal: true`) isolated from frontend/edge containers.

---

## Local Demo Credentials (Synthetic Accounts Only)

> **Security Note:** Change or disable seeded demo accounts before any non-local deployment.

| Role | Email | Password | Tenant |
| :--- | :--- | :--- | :--- |
| `org_admin` | `admin@vanguardfintech.demo` | `ClearShield#Admin2026!` | Vanguard FinTech Solutions Pvt Ltd |
| `security_analyst` | `analyst@vanguardfintech.demo` | `ClearShield#Soc2026!` | Vanguard FinTech Solutions Pvt Ltd |
| `employee` | `employee@vanguardfintech.demo` | `ClearShield#User2026!` | Vanguard FinTech Solutions Pvt Ltd |
| `org_admin` (Tenant 2) | `owner@meridiantax.demo` | `ClearShield#Tenant2!` | Meridian Tax Advisors LLP |

---

## Running Tests, Security Scans & Automation

```powershell
# Pytest (Auth, MFA, BOLA/IDOR, RBAC, CSRF, SQLi, File Upload, Rate Limit, SOC, Automation)
cd clearshield\backend
.\.venv\Scripts\python.exe -m pytest -v

# Bandit SAST
.\.venv\Scripts\bandit.exe -r app -ll

# Dependency Vulnerability Audit
.\.venv\Scripts\pip-audit.exe

# Python Security Automation CLI (reads JSONL logs and generates JSON vulnerability report)
.\.venv\Scripts\python.exe -m app.automation.cli --log-path logs/security_events.jsonl --output ..\security\test-reports\automation_report.json
```

---

## Technical Interview Demonstration Guide

1. **Authentication & MFA (`Settings & MFA`):** Log in as `admin@vanguardfintech.demo`, enable TOTP MFA, observe session rotation and single-use recovery codes.
2. **RBAC & Least Privilege (`Users & RBAC`):** Log in as `employee@vanguardfintech.demo` — note that SOC, Security Centre, and User Management routes are hidden in UI and return `403 Forbidden` with a security event if called directly via API.
3. **Multi-Tenant Isolation & BOLA/IDOR (`Invoices` + `SOC Monitoring`):** Demonstrate that `Vanguard FinTech` cannot query `Meridian Tax` invoice UUIDs (`404 Not Found`), which simultaneously triggers a `critical` Cross-Tenant Probe alert in the SOC Dashboard.
4. **Incident Response Workflow (`SOC Monitoring`):** Click **Sim Brute Force** or **Sim IDOR Probe**, triage the generated alert, and step the incident through `Detection → Analysis → Containment → Eradication → Recovery → Lessons Learned`.
5. **Local Cloud Posture Simulation (`Security Centre`):** Run live posture checks showing MFA coverage, CORS allow-list, Fernet encryption, audit logging, and segmented network boundaries.
6. **Governance & Threat Model (`Vuln & Compliance`):** Walk through the OWASP verification report, STRIDE threat model, risk register, and ISO 27001 / SOC 2 / DPDP control mappings.
