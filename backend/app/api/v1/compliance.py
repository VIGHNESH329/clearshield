from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.security import (
    ComplianceControl,
    RiskRegister,
    ThreatRegister,
    Vulnerability,
)
from app.schemas.security import (
    ComplianceControlResponse,
    RiskRegisterResponse,
    ThreatRegisterResponse,
    VulnerabilityResponse,
)
from app.security.deps import AuthContext, require_permission


router = APIRouter(prefix="/compliance", tags=["Compliance & Threat Analysis"])


@router.get("/vulnerabilities", response_model=list[VulnerabilityResponse])
def list_vulnerabilities(
    ctx: AuthContext = Depends(require_permission("security:read")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(Vulnerability)
        .where((Vulnerability.tenant_id == ctx.tenant_id) | (Vulnerability.tenant_id.is_(None)))
        .order_by(Vulnerability.code)
    ).all()
    return [VulnerabilityResponse.model_validate(r) for r in rows]


@router.get("/controls", response_model=list[ComplianceControlResponse])
def list_compliance_controls(
    framework: str | None = Query(default=None, max_length=64),
    ctx: AuthContext = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
):
    stmt = select(ComplianceControl).where(
        (ComplianceControl.tenant_id == ctx.tenant_id) | (ComplianceControl.tenant_id.is_(None))
    )
    if framework:
        stmt = stmt.where(ComplianceControl.framework == framework)
    rows = db.scalars(stmt.order_by(ComplianceControl.framework, ComplianceControl.control_id)).all()
    return [ComplianceControlResponse.model_validate(r) for r in rows]


@router.get("/risks", response_model=list[RiskRegisterResponse])
def list_risks(
    ctx: AuthContext = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(RiskRegister)
        .where((RiskRegister.tenant_id == ctx.tenant_id) | (RiskRegister.tenant_id.is_(None)))
        .order_by(RiskRegister.risk_code)
    ).all()
    return [RiskRegisterResponse.model_validate(r) for r in rows]


@router.get("/threats", response_model=list[ThreatRegisterResponse])
def list_threats(
    ctx: AuthContext = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(ThreatRegister)
        .where((ThreatRegister.tenant_id == ctx.tenant_id) | (ThreatRegister.tenant_id.is_(None)))
        .order_by(ThreatRegister.stride_category)
    ).all()
    return [ThreatRegisterResponse.model_validate(r) for r in rows]
