# Logical Network Segmentation & Firewall Policy Simulation

Because AWS is unavailable in this environment, ClearShield models VPC network segmentation locally using Docker Compose networks (`frontend_net` and `backend_net`) and documents the equivalent firewall / Security Group / NACL policies.

## 1. Docker Network Isolation (`docker-compose.yml`)

- `frontend_net` (bridge): Connects `nginx`, `frontend`, and `backend`.
- `backend_net` (bridge, **`internal: true`**): Connects `backend` and `postgres`. Because `internal: true` removes the default gateway, `postgres` has **zero** direct connectivity from the host external interface (except explicit local dev port binding if enabled) or from `nginx`/`frontend`.

## 2. Simulated Security Groups (Stateful)

| Security Group | Attached Resource | Inbound Rules | Outbound Rules |
| :--- | :--- | :--- | :--- |
| `sg-edge-proxy` | Nginx / Frontend | Allow TCP `8080`, `5173` from `127.0.0.1/32` | Allow TCP `8000` to `sg-app-api` |
| `sg-app-api` | FastAPI Backend | Allow TCP `8000` from `sg-edge-proxy` (and `127.0.0.1/32` in local dev) | Allow TCP `5432` to `sg-db-postgres`; **Deny** arbitrary outbound internet (SSRF egress control) |
| `sg-db-postgres` | PostgreSQL 16 | Allow TCP `5432` **only** from `sg-app-api` | **Deny all** outbound |

## 3. Simulated Network ACLs (Stateless Subnet Boundaries)

| Subnet | Rule # | Direction | Protocol / Port | CIDR | Action | Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `subnet-public-dmz` | 100 | Inbound | TCP 8080, 443 | `127.0.0.1/32` | ALLOW | Local workstation access only |
| `subnet-public-dmz` | 200 | Inbound | ALL | `0.0.0.0/0` | DENY | Default deny untrusted public exposure |
| `subnet-private-app` | 100 | Inbound | TCP 8000 | `172.28.1.0/24` (`frontend_net`) | ALLOW | Traffic only from edge proxy |
| `subnet-private-db` | 100 | Inbound | TCP 5432 | `172.28.2.0/24` (`backend_net`) | ALLOW | DB access restricted to backend tier |
| `subnet-private-db` | 200 | Outbound | ALL | `0.0.0.0/0` | DENY | Prevent exfiltration from DB tier |

## 4. Local TLS Configuration Guidance

For local HTTPS testing without external CAs, generate a self-signed localhost certificate with `mkcert` or OpenSSL (`scripts/generate_local_tls.ps1`) and configure Nginx on port `8443` with TLSv1.2/TLSv1.3 only, `COOKIE_SECURE=true`, and HSTS enabled.
