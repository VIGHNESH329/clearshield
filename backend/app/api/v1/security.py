from collections import Counter
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.middleware.security import get_client_ip
from app.models.security import AuditLog, SecurityAlert, SecurityEvent, SecurityIncident
from app.monitoring.detector import evaluate_detection_rules
from app.monitoring.logger import record_audit_log, record_security_event
from app.schemas.security import (
    AlertStatusUpdateRequest,
    AuditLogResponse,
    IncidentCreateRequest,
    IncidentUpdateRequest,
    SecurityAlertResponse,
    SecurityEventResponse,
    SecurityIncidentResponse,
    SecuritySummaryResponse,
)
from app.security.deps import AuthContext, require_permission
from app.services.cloud_sim import run_local_cloud_posture_checks


router = APIRouter(prefix="/security", tags=["Security & SOC"])


@router.get("/events", response_model=list[SecurityEventResponse])
def list_security_events(
    limit: int = Query(default=50, ge=1, le=200),
    severity: str | None = Query(default=None, pattern=r"^(critical|high|medium|low)$"),
    category: str | None = Query(default=None, max_length=64),
    ctx: AuthContext = Depends(require_permission("security:read")),
    db: Session = Depends(get_db),
):
    stmt = select(SecurityEvent).where(
        (SecurityEvent.tenant_id == ctx.tenant_id) | (SecurityEvent.tenant_id.is_(None))
    )
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
    if category:
        stmt = stmt.where(SecurityEvent.category == category)

    rows = db.scalars(stmt.order_by(SecurityEvent.occurred_at.desc()).limit(limit)).all()
    return [SecurityEventResponse.model_validate(r) for r in rows]


@router.get("/alerts", response_model=list[SecurityAlertResponse])
def list_security_alerts(
    status_filter: str | None = Query(default=None, pattern=r"^(open|acknowledged|resolved|false_positive)$"),
    ctx: AuthContext = Depends(require_permission("security:read")),
    db: Session = Depends(get_db),
):
    stmt = select(SecurityAlert).where(
        (SecurityAlert.tenant_id == ctx.tenant_id) | (SecurityAlert.tenant_id.is_(None))
    )
    if status_filter:
        stmt = stmt.where(SecurityAlert.status == status_filter)
    rows = db.scalars(stmt.order_by(SecurityAlert.created_at.desc()).limit(100)).all()
    return [SecurityAlertResponse.model_validate(r) for r in rows]


@router.patch("/alerts/{alert_id}", response_model=SecurityAlertResponse)
def update_alert_status(
    alert_id: uuid.UUID,
    payload: AlertStatusUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("security:manage")),
    db: Session = Depends(get_db),
):
    alert = db.get(SecurityAlert, alert_id)
    if not alert or (alert.tenant_id is not None and alert.tenant_id != ctx.tenant_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    alert.status = payload.status
    record_audit_log(
        db,
        action="security.alert_updated",
        resource_type="security_alert",
        resource_id=str(alert.id),
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"status": payload.status},
    )
    db.commit()
    db.refresh(alert)
    return SecurityAlertResponse.model_validate(alert)


@router.get("/audit-logs", response_model=list[AuditLogResponse])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=250),
    action: str | None = Query(default=None, max_length=120),
    ctx: AuthContext = Depends(require_permission("security:read")),
    db: Session = Depends(get_db),
):
    stmt = select(AuditLog).where(AuditLog.tenant_id == ctx.tenant_id)
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
    rows = db.scalars(stmt.order_by(AuditLog.created_at.desc()).limit(limit)).all()
    return [AuditLogResponse.model_validate(r) for r in rows]


@router.get("/summary", response_model=SecuritySummaryResponse)
def get_security_summary(
    ctx: AuthContext = Depends(require_permission("security:read")),
    db: Session = Depends(get_db),
):
    events = db.scalars(
        select(SecurityEvent)
        .where((SecurityEvent.tenant_id == ctx.tenant_id) | (SecurityEvent.tenant_id.is_(None)))
        .order_by(SecurityEvent.occurred_at.desc())
    ).all()

    alerts = db.scalars(
        select(SecurityAlert).where(
            (SecurityAlert.tenant_id == ctx.tenant_id) | (SecurityAlert.tenant_id.is_(None))
        )
    ).all()

    incidents = db.scalars(
        select(SecurityIncident).where(
            (SecurityIncident.tenant_id == ctx.tenant_id) | (SecurityIncident.tenant_id.is_(None)),
            SecurityIncident.status != "resolved",
        )
    ).all()

    sev_counts = Counter(e.severity for e in events)
    cat_counts = Counter(e.category for e in events)

    return SecuritySummaryResponse(
        total_events=len(events),
        critical_alerts=sum(1 for a in alerts if a.severity == "critical" and a.status != "resolved"),
        high_alerts=sum(1 for a in alerts if a.severity == "high" and a.status != "resolved"),
        open_alerts=sum(1 for a in alerts if a.status == "open"),
        open_incidents=len(incidents),
        events_by_severity=dict(sev_counts),
        events_by_category=dict(cat_counts),
        recent_events=[SecurityEventResponse.model_validate(e) for e in events[:15]],
    )


@router.get("/incidents", response_model=list[SecurityIncidentResponse])
def list_incidents(
    ctx: AuthContext = Depends(require_permission("security:read")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(SecurityIncident)
        .where((SecurityIncident.tenant_id == ctx.tenant_id) | (SecurityIncident.tenant_id.is_(None)))
        .order_by(SecurityIncident.updated_at.desc())
    ).all()
    return [SecurityIncidentResponse.model_validate(r) for r in rows]


@router.post("/incidents", response_model=SecurityIncidentResponse, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("security:manage")),
    db: Session = Depends(get_db),
):
    incident = SecurityIncident(
        tenant_id=ctx.tenant_id,
        alert_id=payload.alert_id,
        assigned_to_user_id=ctx.user.id,
        title=payload.title.strip(),
        summary=payload.summary.strip(),
        severity=payload.severity,
        status="open",
        ir_phase="Detection",
    )
    db.add(incident)
    record_audit_log(
        db,
        action="security.incident_created",
        resource_type="security_incident",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"title": incident.title, "severity": incident.severity},
    )
    db.commit()
    db.refresh(incident)
    return SecurityIncidentResponse.model_validate(incident)


@router.patch("/incidents/{incident_id}", response_model=SecurityIncidentResponse)
def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("security:manage")),
    db: Session = Depends(get_db),
):
    incident = db.get(SecurityIncident, incident_id)
    if not incident or (incident.tenant_id is not None and incident.tenant_id != ctx.tenant_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    if payload.status is not None:
        incident.status = payload.status
    if payload.ir_phase is not None:
        incident.ir_phase = payload.ir_phase
    if payload.containment_notes is not None:
        incident.containment_notes = payload.containment_notes
    if payload.eradication_notes is not None:
        incident.eradication_notes = payload.eradication_notes
    if payload.recovery_notes is not None:
        incident.recovery_notes = payload.recovery_notes
    if payload.lessons_learned is not None:
        incident.lessons_learned = payload.lessons_learned

    record_audit_log(
        db,
        action="security.incident_updated",
        resource_type="security_incident",
        resource_id=str(incident.id),
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"status": incident.status, "ir_phase": incident.ir_phase},
    )
    db.commit()
    db.refresh(incident)
    return SecurityIncidentResponse.model_validate(incident)


@router.get("/cloud-posture")
def get_local_cloud_posture(
    ctx: AuthContext = Depends(require_permission("security:read")),
    db: Session = Depends(get_db),
):
    return run_local_cloud_posture_checks(db, ctx.tenant_id)


@router.post("/simulate-event")
def trigger_local_security_simulation(
    scenario: str = Query(
        default="brute_force",
        pattern=r"^(brute_force|cross_tenant_probe|privilege_escalation)$",
    ),
    request: Request = None,
    ctx: AuthContext = Depends(require_permission("security:manage")),
    db: Session = Depends(get_db),
):
    """Controlled local-only simulation trigger for interview demonstrations."""
    client_ip = get_client_ip(request) if request else "127.0.0.1"
    generated_alerts = 0

    if scenario == "brute_force":
        sim_ip = "198.51.100.77"
        for idx in range(5):
            ev = record_security_event(
                db,
                event_type="auth.login_failed",
                category="authentication",
                severity="medium",
                message=f"[SIMULATION] Failed login attempt #{idx + 1} from {sim_ip}",
                tenant_id=ctx.tenant_id,
                user_id=ctx.user.id,
                source_ip=sim_ip,
                endpoint="/api/v1/auth/login",
                metadata={"simulated": True},
            )
            generated_alerts += len(evaluate_detection_rules(db, event=ev))
    elif scenario == "cross_tenant_probe":
        ev = record_security_event(
            db,
            event_type="tenant.cross_tenant_access_attempt",
            category="tenant_isolation",
            severity="critical",
            message="[SIMULATION] Blocked cross-tenant invoice read probe",
            tenant_id=ctx.tenant_id,
            user_id=ctx.user.id,
            source_ip=client_ip,
            endpoint="/api/v1/invoices/simulated-foreign-id",
            metadata={"simulated": True},
        )
        generated_alerts += len(evaluate_detection_rules(db, event=ev))
    elif scenario == "privilege_escalation":
        ev = record_security_event(
            db,
            event_type="authz.privilege_escalation_attempt",
            category="authorization",
            severity="critical",
            message="[SIMULATION] Blocked unauthorized role escalation attempt",
            tenant_id=ctx.tenant_id,
            user_id=ctx.user.id,
            source_ip=client_ip,
            endpoint="/api/v1/users/members/self/role",
            metadata={"simulated": True},
        )
        generated_alerts += len(evaluate_detection_rules(db, event=ev))

    record_audit_log(
        db,
        action="security.simulation_triggered",
        resource_type="security_simulation",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=client_ip,
        details={"scenario": scenario, "alerts_created": generated_alerts},
    )
    db.commit()
    return {"status": "simulated", "scenario": scenario, "alerts_created": generated_alerts}
