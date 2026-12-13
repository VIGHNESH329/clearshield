from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
from typing import Any, Dict, List


IPV4_PATTERN = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


@dataclass
class DetectionThresholds:
    brute_force_attempts: int = 10
    brute_force_window_minutes: int = 5
    suspicious_ip_denied_threshold: int = 4
    suspicious_ip_window_minutes: int = 10
    allow_simulated_containment: bool = False


@dataclass
class ParsedLogResult:
    valid_events: List[Dict[str, Any]] = field(default_factory=list)
    malformed_lines: List[Dict[str, Any]] = field(default_factory=list)


def _parse_timestamp(raw_ts: Any) -> datetime | None:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def parse_jsonl_security_logs(log_path: str | Path) -> ParsedLogResult:
    """Parse centralized JSONL security event logs while safely skipping malformed records."""
    path = Path(log_path)
    result = ParsedLogResult()
    if not path.exists():
        return result

    with path.open("r", encoding="utf-8") as fp:
        for line_no, raw_line in enumerate(fp, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                result.malformed_lines.append({"line": line_no, "error": str(exc)})
                continue

            if not isinstance(record, dict) or "event_type" not in record or "timestamp" not in record:
                result.malformed_lines.append(
                    {"line": line_no, "error": "Missing required fields (event_type, timestamp)"}
                )
                continue

            parsed_ts = _parse_timestamp(record.get("timestamp"))
            if parsed_ts is None:
                result.malformed_lines.append({"line": line_no, "error": "Invalid ISO timestamp"})
                continue

            normalized = dict(record)
            normalized["_parsed_ts"] = parsed_ts
            result.valid_events.append(normalized)

    result.valid_events.sort(key=lambda item: item["_parsed_ts"])
    return result


def detect_brute_force(
    events: List[Dict[str, Any]],
    thresholds: DetectionThresholds,
) -> List[Dict[str, Any]]:
    """Detect IPs exceeding failed login threshold within the sliding window."""
    failed_by_ip: Dict[str, List[datetime]] = defaultdict(list)
    for ev in events:
        if ev.get("event_type") == "auth.login_failed" and ev.get("source_ip"):
            failed_by_ip[str(ev["source_ip"])].append(ev["_parsed_ts"])

    alerts: List[Dict[str, Any]] = []
    window = timedelta(minutes=thresholds.brute_force_window_minutes)

    for ip, timestamps in failed_by_ip.items():
        left = 0
        max_in_window = 0
        window_end_ts: datetime | None = None
        for right, ts in enumerate(timestamps):
            while ts - timestamps[left] > window:
                left += 1
            count = right - left + 1
            if count > max_in_window:
                max_in_window = count
                window_end_ts = ts

        if max_in_window >= thresholds.brute_force_attempts:
            alerts.append(
                {
                    "rule": "brute_force_detection",
                    "severity": "high" if max_in_window < thresholds.brute_force_attempts * 2 else "critical",
                    "source_ip": ip,
                    "attempts_in_window": max_in_window,
                    "window_minutes": thresholds.brute_force_window_minutes,
                    "detected_at": window_end_ts.isoformat() if window_end_ts else None,
                    "simulated_action": (
                        "marked_for_simulated_rate_limit_block"
                        if thresholds.allow_simulated_containment
                        else "alert_only_no_auto_block"
                    ),
                }
            )
    return alerts


def analyze_failed_logins(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize failed logins by source IP and targeted endpoint/message patterns."""
    failed = [ev for ev in events if ev.get("event_type") == "auth.login_failed"]
    by_ip: Dict[str, int] = defaultdict(int)
    email_pattern = re.compile(r"for\s+([A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9-.]+)")
    by_target_email: Dict[str, int] = defaultdict(int)

    for ev in failed:
        ip = str(ev.get("source_ip") or "unknown")
        by_ip[ip] += 1
        match = email_pattern.search(str(ev.get("message") or ""))
        if match:
            by_target_email[match.group(1)] += 1

    return {
        "total_failed_logins": len(failed),
        "unique_source_ips": len(by_ip),
        "failures_by_ip": dict(sorted(by_ip.items(), key=lambda x: x[1], reverse=True)),
        "targeted_accounts": dict(sorted(by_target_email.items(), key=lambda x: x[1], reverse=True)),
    }


def detect_suspicious_ips(
    events: List[Dict[str, Any]],
    thresholds: DetectionThresholds,
) -> List[Dict[str, Any]]:
    """Identify IPs exhibiting repeated denials, cross-tenant probes, or escalation attempts."""
    suspicious_types = {
        "authz.permission_denied",
        "authz.privilege_escalation_attempt",
        "tenant.cross_tenant_access_attempt",
        "security.csrf_mismatch",
        "security.csrf_missing",
    }
    by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        ip = ev.get("source_ip")
        if ip and ev.get("event_type") in suspicious_types:
            by_ip[str(ip)].append(ev)

    findings: List[Dict[str, Any]] = []
    window = timedelta(minutes=thresholds.suspicious_ip_window_minutes)
    for ip, ev_list in by_ip.items():
        latest_ts = ev_list[-1]["_parsed_ts"]
        recent = [e for e in ev_list if latest_ts - e["_parsed_ts"] <= window]
        has_critical = any(e.get("severity") == "critical" for e in recent)
        if len(recent) >= thresholds.suspicious_ip_denied_threshold or has_critical:
            findings.append(
                {
                    "rule": "suspicious_ip_activity",
                    "source_ip": ip,
                    "is_valid_ipv4": bool(IPV4_PATTERN.match(ip)),
                    "event_count": len(recent),
                    "event_types": sorted({str(e.get("event_type")) for e in recent}),
                    "severity": "critical" if has_critical else "high",
                }
            )
    return findings


def correlate_security_events(
    log_path: str | Path,
    thresholds: DetectionThresholds | None = None,
) -> Dict[str, Any]:
    """Run full correlation pipeline across JSONL logs and produce structured alerts + summary."""
    cfg = thresholds or DetectionThresholds()
    parsed = parse_jsonl_security_logs(log_path)

    brute_force_alerts = detect_brute_force(parsed.valid_events, cfg)
    suspicious_ip_alerts = detect_suspicious_ips(parsed.valid_events, cfg)
    failed_summary = analyze_failed_logins(parsed.valid_events)

    # Multi-stage correlation: same IP had failed logins AND authorization/tenant probes
    bf_ips = {a["source_ip"] for a in brute_force_alerts}
    sus_ips = {a["source_ip"] for a in suspicious_ip_alerts}
    escalated_ips = sorted(bf_ips & sus_ips)

    correlated_incidents = [
        {
            "rule": "multi_stage_intrusion_correlation",
            "severity": "critical",
            "source_ip": ip,
            "summary": f"IP {ip} triggered both brute-force login alerts and unauthorized/cross-tenant probes.",
        }
        for ip in escalated_ips
    ]

    all_alerts = brute_force_alerts + suspicious_ip_alerts + correlated_incidents
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "log_path": str(log_path),
        "total_valid_events": len(parsed.valid_events),
        "malformed_records_skipped": len(parsed.malformed_lines),
        "malformed_details": parsed.malformed_lines,
        "failed_login_analysis": failed_summary,
        "alerts_generated": len(all_alerts),
        "alerts": all_alerts,
    }
