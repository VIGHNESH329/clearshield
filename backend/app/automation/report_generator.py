from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict

from app.automation.log_analyzer import DetectionThresholds, correlate_security_events


def generate_vulnerability_report(
    log_path: str | Path,
    output_path: str | Path | None = None,
    thresholds: DetectionThresholds | None = None,
) -> Dict[str, Any]:
    """Generate a structured JSON security & vulnerability assessment report."""
    correlation = correlate_security_events(log_path, thresholds=thresholds)
    report = {
        "report_title": "ClearShield Automated Security Correlation & Assessment Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": "Local Windows/Docker Simulation (No AWS)",
        "log_correlation": correlation,
        "recommended_actions": [
            "Review high/critical brute-force alerts and verify account lockout telemetry.",
            "Investigate any cross-tenant access probes in the SOC Incident Response workflow.",
            "Ensure TOTP MFA is enabled for all org_admin and security_analyst accounts.",
        ],
    }

    if output_path is not None:
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return report
