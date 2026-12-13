# ClearShield – System & Security Architecture

> **Environment Disclaimer:** ClearShield runs 100% locally on Windows/Docker without AWS or external cloud services. All cloud security posture checks, IAM simulations, and GST compliance workflows are local simulations using synthetic data.

## 1. High-Level Architecture

```mermaid
flowchart TD
    B["Browser (React 18 + TypeScript + Vite)"] -->|"HTTPS/HTTP + HttpOnly Session Cookie + CSRF Header"| RP["Nginx Reverse Proxy (Optional Local Boundary)"]
    RP -->|"Internal Proxy"| API["FastAPI REST API (/api/v1)"]
    B -.->|"Direct Local Dev (Vite Proxy)"| API

    subgraph AppTier["Application & Security Tier (backend_net / frontend_net)"]
        API --> MW["Security Middleware\n(Headers, CORS, TrustedHost, Rate Limiter, CSRF)"]
        MW --> AUTH["Authentication & Authorization\n(Argon2id, Server Sessions, TOTP MFA, RBAC, Tenant Isolation)"]
        AUTH --> SVC["Business Logic Services\n(Invoices, Customers, GST Sim, Cloud Sim, Compliance)"]
        SVC --> MON["Local Security Monitoring Engine\n(Correlation Rules, Alerting, Incident Workflow)"]
        SVC --> ENC["Field-Level Encryption (Fernet AES-128-CBC + HMAC-SHA256)"]
    end

    subgraph DataTier["Isolated Data Tier (backend_net internal: true)"]
        SVC --> DB[("PostgreSQL 16 Database\n(UUID PKs, Foreign Keys, UTC Timestamps, Tenant Scoping)")]
        MON --> LOG["Centralized JSONL Security Log\n(logs/security_events.jsonl)"]
    end

    subgraph AutoTier["Python Security Automation Package"]
        LOG --> AUTO["Brute-Force Detector, IP Anomaly Analyzer,\nCorrelation Engine, Report Generator"]
        API -.->|"Local Attack Simulation"| TEST["API Security Testing Utility & Pytest Suite"]
    end
```

## 2. Trust Boundaries & Network Segmentation

| Zone | Trust Level | Components | Allowed Ingress | Allowed Egress | Cloud Equivalent (Conceptual) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Zone 0: Untrusted Client** | Untrusted | Browser / API Client | User interaction | Port 8080 (Nginx) or 5173 (Vite) | Public Internet |
| **Zone 1: DMZ / Edge** | Semi-Trusted | Nginx Reverse Proxy, Frontend static assets | TCP 8080/5173 from localhost | `backend:8000` on `frontend_net` | ALB / CloudFront + Public Subnet |
| **Zone 2: App Tier** | Trusted | FastAPI, Security Middleware, Auth/RBAC, Monitoring Engine | TCP 8000 from `frontend_net` | `postgres:5432` on `backend_net` | Private App Subnet + App Security Group |
| **Zone 3: Data Tier** | Highly Restricted | PostgreSQL 16 (`internal: true`), JSONL Security Logs, Fernet Key | TCP 5432 **only** from `backend` | None (No external route) | Isolated DB Subnet + NACL + DB Security Group |

## 3. Defence-in-Depth Layers

1. **Edge & Transport**: Nginx security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`), body size cap (`5MB`), local TLS configuration guide.
2. **Middleware**: Strict CORS allow-list, `TrustedHostMiddleware`, per-IP sliding-window rate limiting (`AUTH_RATE_LIMIT_PER_MINUTE` / `RATE_LIMIT_REQUESTS_PER_MINUTE`), Double-Submit CSRF verification for cookie-authenticated state-changing requests.
3. **Identity & Session**: Argon2id (`argon2-cffi`) password hashing, cryptographically random server-side session tokens stored as SHA-256 hashes in PostgreSQL `sessions` table, `HttpOnly` + `SameSite=Lax` cookies, session rotation upon login and MFA verification, TOTP MFA (`pyotp`) with hashed single-use recovery codes.
4. **Authorization & Multi-Tenancy**: Deny-by-default RBAC (`permissions` + `role_permissions`), mandatory server-side membership lookup in `organization_members`, strict `tenant_id` scoping on all queries (`customers`, `invoices`, `audit_logs`, `security_events`), and client-supplied tenant tampering rejection.
5. **Data Protection**: Sensitive fields (e.g., customer tax ID / PAN/GSTIN notes, MFA TOTP secrets, bank account references) encrypted at rest via authenticated encryption (`cryptography.fernet.Fernet`) before persistence.
6. **Observability & Detection**: Every auth event, access denial, cross-tenant probe, rate-limit hit, and administrative mutation writes both to PostgreSQL (`audit_logs` / `security_events`) and `logs/security_events.jsonl`, feeding real-time correlation rules and incident creation.
