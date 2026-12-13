from typing import Any, Dict, List
import httpx


def run_api_security_checks(base_url: str = "http://127.0.0.1:8000") -> Dict[str, Any]:
    """
    Execute non-destructive local API security verification probes against ClearShield.
    Tests unauthenticated access rejection, mass assignment rejection, and security headers.
    """
    checks: List[Dict[str, Any]] = []
    with httpx.Client(base_url=base_url, timeout=10.0) as client:
        # 1. Security Headers on /health
        health_resp = client.get("/health")
        required_headers = [
            "x-content-type-options",
            "x-frame-options",
            "content-security-policy",
            "referrer-policy",
        ]
        missing_headers = [h for h in required_headers if h not in {k.lower() for k in health_resp.headers.keys()}]
        checks.append(
            {
                "check": "security_headers_present",
                "passed": health_resp.status_code == 200 and len(missing_headers) == 0,
                "status_code": health_resp.status_code,
                "detail": "All baseline security headers present" if not missing_headers else f"Missing: {missing_headers}",
            }
        )

        # 2. Unauthenticated access denial on protected endpoints
        for ep in ["/api/v1/auth/me", "/api/v1/invoices", "/api/v1/security/events"]:
            resp = client.get(ep)
            checks.append(
                {
                    "check": f"unauthenticated_blocked:{ep}",
                    "passed": resp.status_code == 401,
                    "status_code": resp.status_code,
                    "detail": "Returned 401 Unauthorized as expected" if resp.status_code == 401 else "Unexpected response",
                }
            )

        # 3. Mass Assignment rejection on /api/v1/auth/register
        mass_assign_resp = client.post(
            "/api/v1/auth/register",
            json={
                "email": "massassign-probe@clearshield.demo",
                "full_name": "Probe User",
                "password": "Probe#Password123",
                "is_platform_admin": True,
            },
        )
        checks.append(
            {
                "check": "mass_assignment_rejected",
                "passed": mass_assign_resp.status_code == 422,
                "status_code": mass_assign_resp.status_code,
                "detail": "Rejected extra field is_platform_admin with 422" if mass_assign_resp.status_code == 422 else mass_assign_resp.text,
            }
        )

    passed_count = sum(1 for c in checks if c["passed"])
    return {
        "target": base_url,
        "total_checks": len(checks),
        "passed": passed_count,
        "failed": len(checks) - passed_count,
        "results": checks,
    }
