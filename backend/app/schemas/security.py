from datetime import datetime
from typing import Any, Dict, List, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.auth import StrictModel


class SecurityEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: Optional[uuid.UUID] = None
    user_id: Optional[uuid.UUID] = None
    event_type: str
    category: str
    severity: str
    source_ip: Optional[str] = None
    endpoint: Optional[str] = None
    message: str
    metadata_json: Dict[str, Any] = {}
    occurred_at: datetime


class SecurityAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: Optional[uuid.UUID] = None
    rule_name: str
    title: str
    description: str
    severity: str
    status: str
    source_ip: Optional[str] = None
    target_user_id: Optional[uuid.UUID] = None
    evidence: Dict[str, Any] = {}
    created_at: datetime


class AlertStatusUpdateRequest(StrictModel):
    status: str = Field(pattern=r"^(open|acknowledged|resolved|false_positive)$")


class SecurityIncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: Optional[uuid.UUID] = None
    alert_id: Optional[uuid.UUID] = None
    assigned_to_user_id: Optional[uuid.UUID] = None
    title: str
    summary: str
    severity: str
    status: str
    ir_phase: str
    containment_notes: Optional[str] = None
    eradication_notes: Optional[str] = None
    recovery_notes: Optional[str] = None
    lessons_learned: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class IncidentCreateRequest(StrictModel):
    alert_id: Optional[uuid.UUID] = None
    title: str = Field(min_length=4, max_length=255)
    summary: str = Field(min_length=10, max_length=3000)
    severity: str = Field(pattern=r"^(critical|high|medium|low)$")


class IncidentUpdateRequest(StrictModel):
    status: Optional[str] = Field(default=None, pattern=r"^(open|investigating|contained|resolved)$")
    ir_phase: Optional[str] = Field(
        default=None,
        pattern=r"^(Detection|Analysis|Containment|Eradication|Recovery|Lessons Learned)$",
    )
    containment_notes: Optional[str] = Field(default=None, max_length=3000)
    eradication_notes: Optional[str] = Field(default=None, max_length=3000)
    recovery_notes: Optional[str] = Field(default=None, max_length=3000)
    lessons_learned: Optional[str] = Field(default=None, max_length=3000)


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: Optional[uuid.UUID] = None
    actor_user_id: Optional[uuid.UUID] = None
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    outcome: str
    ip_address: Optional[str] = None
    details: Dict[str, Any] = {}
    created_at: datetime


class VulnerabilityResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    code: str
    title: str
    category: str
    severity: str
    status: str
    attack_scenario: str
    expected_behavior: str
    actual_result: str
    remediation: str
    created_at: datetime


class ComplianceControlResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    framework: str
    control_id: str
    title: str
    domain: str
    implementation_status: str
    evidence_summary: str
    owner_role: str


class RiskRegisterResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    risk_code: str
    title: str
    asset: str
    likelihood: int
    impact: int
    risk_rating: str
    mitigation_plan: str
    status: str


class ThreatRegisterResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    stride_category: str
    threat_description: str
    affected_asset: str
    attack_scenario: str
    likelihood: str
    impact: str
    risk_rating: str
    mitigation: str


class SecuritySummaryResponse(BaseModel):
    total_events: int
    critical_alerts: int
    high_alerts: int
    open_alerts: int
    open_incidents: int
    events_by_severity: Dict[str, int]
    events_by_category: Dict[str, int]
    recent_events: List[SecurityEventResponse]
