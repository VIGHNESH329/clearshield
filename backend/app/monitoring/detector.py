from datetime import datetime, timedelta, timezone
from typing import Optional
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.security import SecurityAlert, SecurityEvent, SecurityIncident


def _create_alert_if_not_recent(
    db: Session,
    *,
    rule_name: str,
    title: str,
    description: str,
    severity: str,
    tenant_id: Optional[uuid.UUID] = None,
    source_ip: Optional[str] = None,
    target_user_id: Optional[uuid.UUID] = None,
    evidence: Optional[dict] = None,
    dedup_minutes: int = 10,
) -> Optional[SecurityAlert]:
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=dedup_minutes)
    stmt = select(SecurityAlert).where(
        SecurityAlert.rule_name == rule_name,
        SecurityAlert.status.in_(["open", "acknowledged"]),
        SecurityAlert.created_at >= cutoff,
    )
    if source_ip:
        stmt = stmt.where(SecurityAlert.source_ip == source_ip)
    if target_user_id:
        stmt = stmt.where(SecurityAlert.target_user_id == target_user_id)

    existing = db.scalar(stmt)
    if existing:
        return None

    alert = SecurityAlert(
        tenant_id=tenant_id,
        rule_name=rule_name,
        title=title,
        description=description,
        severity=severity,
        status="open",
        source_ip=source_ip,
        target_user_id=target_user_id,
        evidence=evidence or {},
    )
    db.add(alert)
    db.flush()

    if severity in {"critical", "high"}:
        incident = SecurityIncident(
            tenant_id=tenant_id,
            alert_id=alert.id,
            title=f"[AUTO-IR] {title}",
            summary=description,
            severity=severity,
            status="open",
            ir_phase="Detection",
        )
        db.add(incident)
        db.flush()

    return alert


def evaluate_detection_rules(
    db: Session,
    *,
    event: SecurityEvent,
    previous_ip: Optional[str] = None,
) -> list[SecurityAlert]:
    """Run real-time correlation rules against incoming security events."""
    created_alerts: list[SecurityAlert] = []
    now = datetime.now(timezone.utc)

    # Rule 1: Multiple failed logins from same IP within 5 minutes (>= 5 in app, >= 10 in batch)
    if event.event_type == "auth.login_failed" and event.source_ip:
        window_start = now - timedelta(minutes=5)
        count = db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.event_type == "auth.login_failed",
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.occurred_at >= window_start,
            )
        ) or 0
        if count >= 5:
            alert = _create_alert_if_not_recent(
                db,
                rule_name="brute_force_failed_logins",
                title=f"Brute-Force Login Pattern from {event.source_ip}",
                description=f"Detected {count} failed login attempts within 5 minutes from IP {event.source_ip}.",
                severity="high" if count < 10 else "critical",
                tenant_id=event.tenant_id,
                source_ip=event.source_ip,
                target_user_id=event.user_id,
                evidence={"failed_attempts_5m": count, "source_ip": event.source_ip},
            )
            if alert:
                created_alerts.append(alert)

    # Rule 2: Login from unusual / changed IP address
    if event.event_type == "auth.login_success" and previous_ip and event.source_ip and previous_ip != event.source_ip:
        alert = _create_alert_if_not_recent(
            db,
            rule_name="unusual_login_ip",
            title="Login Detected From New Source IP",
            description=f"User authenticated from {event.source_ip} (previous login IP: {previous_ip}).",
            severity="medium",
            tenant_id=event.tenant_id,
            source_ip=event.source_ip,
            target_user_id=event.user_id,
            evidence={"previous_ip": previous_ip, "new_ip": event.source_ip},
        )
        if alert:
            created_alerts.append(alert)

    # Rule 3: Repeated unauthorized API requests (>= 3 within 5 minutes)
    if event.event_type in {"authz.permission_denied", "auth.unauthorized"} and event.source_ip:
        window_start = now - timedelta(minutes=5)
        count = db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.event_type.in_(["authz.permission_denied", "auth.unauthorized"]),
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.occurred_at >= window_start,
            )
        ) or 0
        if count >= 3:
            alert = _create_alert_if_not_recent(
                db,
                rule_name="repeated_unauthorized_requests",
                title=f"Repeated Unauthorized API Requests from {event.source_ip}",
                description=f"Detected {count} authorization/authentication denials in 5 minutes.",
                severity="high",
                tenant_id=event.tenant_id,
                source_ip=event.source_ip,
                target_user_id=event.user_id,
                evidence={"denied_requests_5m": count, "endpoint": event.endpoint},
            )
            if alert:
                created_alerts.append(alert)

    # Rule 4: Privilege escalation attempt
    if event.event_type == "authz.privilege_escalation_attempt":
        alert = _create_alert_if_not_recent(
            db,
            rule_name="privilege_escalation_attempt",
            title="Privilege Escalation Attempt Blocked",
            description=event.message,
            severity="critical",
            tenant_id=event.tenant_id,
            source_ip=event.source_ip,
            target_user_id=event.user_id,
            evidence=event.metadata_json,
            dedup_minutes=1,
        )
        if alert:
            created_alerts.append(alert)

    # Rule 5: Cross-tenant resource access probe
    if event.event_type == "tenant.cross_tenant_access_attempt":
        alert = _create_alert_if_not_recent(
            db,
            rule_name="cross_tenant_access_attempt",
            title="Cross-Tenant Resource Probe Detected",
            description=event.message,
            severity="critical",
            tenant_id=event.tenant_id,
            source_ip=event.source_ip,
            target_user_id=event.user_id,
            evidence=event.metadata_json,
            dedup_minutes=1,
        )
        if alert:
            created_alerts.append(alert)

    # Rule 6: Unusual invoice download / bulk export activity (>= 8 invoice reads/exports in 2 minutes)
    if event.event_type == "invoice.accessed" and event.user_id:
        window_start = now - timedelta(minutes=2)
        count = db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.event_type == "invoice.accessed",
                SecurityEvent.user_id == event.user_id,
                SecurityEvent.occurred_at >= window_start,
            )
        ) or 0
        if count >= 8:
            alert = _create_alert_if_not_recent(
                db,
                rule_name="unusual_invoice_download_activity",
                title="High-Volume Invoice Access Anomaly",
                description=f"User accessed {count} individual invoice records within 2 minutes.",
                severity="high",
                tenant_id=event.tenant_id,
                source_ip=event.source_ip,
                target_user_id=event.user_id,
                evidence={"invoice_reads_2m": count},
            )
            if alert:
                created_alerts.append(alert)

    return created_alerts
