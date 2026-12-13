# ClearShield Compliance & Risk Control Matrix

> **Non-Certification Notice:** ClearShield is a local educational/portfolio simulation. Control mappings below demonstrate engineering alignment with ISO 27001, SOC 2 Trust Services Criteria, and the Indian Digital Personal Data Protection (DPDP) Act; they do **not** represent formal legal compliance or third-party certification.

## 1. Framework Control Mapping

| Framework | Control ID | Control Objective | ClearShield Implementation Evidence |
| :--- | :--- | :--- | :--- |
| **ISO 27001** | A.5.15 | Access Control | RBAC permission matrix (`roles`, `permissions`, `role_permissions`), deny-by-default dependencies, server-side tenant membership check. |
| **ISO 27001** | A.5.24 | Incident Management | 6-phase NIST/ISO IR lifecycle (`Detection` → `Analysis` → `Containment` → `Eradication` → `Recovery` → `Lessons Learned`) in `security_incidents`. |
| **ISO 27001** | A.8.15 | Logging & Monitoring | Immutable UTC `audit_logs`, `security_events`, centralized `logs/security_events.jsonl`, and correlation detector. |
| **ISO 27001** | A.8.24 | Cryptography | Argon2id password hashing, SHA-256 session/recovery token digests, Fernet authenticated field encryption. |
| **SOC 2** | CC6.1 | Logical Access Controls | Server-side session tracking, TOTP MFA, session rotation on auth, CSRF double-submit verification. |
| **SOC 2** | CC7.2 | System Monitoring & Anomaly Detection | Real-time detection rules for brute-force logins, unusual login IPs, repeated denials, privilege escalation, cross-tenant probes, and bulk invoice reads. |
| **SOC 2** | PI1.4 | Processing Integrity | Server-side `Decimal` GST slab computation (`CGST`, `SGST`, `IGST`) preventing client-side price/tax manipulation. |
| **SOC 2** | C1.1 | Confidentiality | GSTIN encrypted at rest and masked in API responses (`27***********1Z5`). |
| **Indian DPDP Act** | Sec. 4–5 | Data Minimization & Purpose Limitation | Minimal required customer billing attributes; strict tenant scoping prevents cross-organization exposure. |
| **Indian DPDP Act** | Sec. 8(5) | Reasonable Security Safeguards | Encryption at rest, Argon2id, RBAC, rate limiting, SQLi/XSS/CSRF defenses. |
| **Indian DPDP Act** | Sec. 8(6) | Breach Detection & Response | Automated high/critical alerting + incident response tracking and audit trail. |
