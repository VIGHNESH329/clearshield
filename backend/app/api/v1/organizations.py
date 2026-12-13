from datetime import datetime, timedelta, timezone
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.middleware.security import get_client_ip
from app.models.identity import Organization, OrganizationInvitation, OrganizationMember, Role
from app.monitoring.detector import evaluate_detection_rules
from app.monitoring.logger import record_audit_log, record_security_event
from app.schemas.auth import (
    AcceptInviteRequest,
    InvitationResponse,
    InviteMemberRequest,
    OrganizationCreateRequest,
    OrganizationSummary,
)
from app.security.crypto import encrypt_sensitive_value, generate_opaque_token, hash_token
from app.security.deps import AuthContext, get_current_auth_context, require_permission
from app.services.seed_service import ensure_rbac_seeded, mask_gstin


router = APIRouter(prefix="/organizations", tags=["Organizations"])


@router.post("", response_model=OrganizationSummary, status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    role_map = ensure_rbac_seeded(db)
    slug = f"{re.sub(r'[^a-z0-9]+', '-', payload.name.lower()).strip('-')[:60] or 'org'}-{uuid.uuid4().hex[:6]}"
    org = Organization(
        name=payload.name.strip(),
        slug=slug,
        gstin_encrypted=encrypt_sensitive_value(payload.gstin) if payload.gstin else None,
        gstin_masked=mask_gstin(payload.gstin) if payload.gstin else None,
        industry=payload.industry.strip(),
        country=payload.country.strip(),
    )
    db.add(org)
    db.flush()

    db.add(
        OrganizationMember(
            organization_id=org.id,
            user_id=ctx.user.id,
            role_id=role_map["org_admin"].id,
            status="active",
        )
    )
    ctx.session.active_tenant_id = org.id

    record_audit_log(
        db,
        action="organization.created",
        resource_type="organization",
        resource_id=str(org.id),
        tenant_id=org.id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"name": org.name},
    )
    db.commit()
    db.refresh(org)

    return OrganizationSummary(
        id=org.id,
        name=org.name,
        slug=org.slug,
        gstin_masked=org.gstin_masked,
        industry=org.industry,
        country=org.country,
        role_name="org_admin",
        created_at=org.created_at,
    )


@router.get("", response_model=list[OrganizationSummary])
def list_my_organizations(
    ctx: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    memberships = db.scalars(
        select(OrganizationMember).where(
            OrganizationMember.user_id == ctx.user.id,
            OrganizationMember.status == "active",
        )
    ).all()
    results: list[OrganizationSummary] = []
    for m in memberships:
        org = db.get(Organization, m.organization_id)
        role = db.get(Role, m.role_id)
        if org:
            results.append(
                OrganizationSummary(
                    id=org.id,
                    name=org.name,
                    slug=org.slug,
                    gstin_masked=org.gstin_masked,
                    industry=org.industry,
                    country=org.country,
                    role_name=role.name if role else None,
                    created_at=org.created_at,
                )
            )
    return results


@router.get("/{organization_id}", response_model=OrganizationSummary)
def get_organization(
    organization_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    membership = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.user_id == ctx.user.id,
            OrganizationMember.status == "active",
        )
    )
    if not membership:
        ev = record_security_event(
            db,
            event_type="tenant.cross_tenant_access_attempt",
            category="tenant_isolation",
            severity="critical",
            message=f"User {ctx.user.email} probed organization {organization_id}",
            tenant_id=ctx.tenant_id,
            user_id=ctx.user.id,
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
        )
        evaluate_detection_rules(db, event=ev)
        db.commit()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    org = db.get(Organization, organization_id)
    role = db.get(Role, membership.role_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    return OrganizationSummary(
        id=org.id,
        name=org.name,
        slug=org.slug,
        gstin_masked=org.gstin_masked,
        industry=org.industry,
        country=org.country,
        role_name=role.name if role else None,
        created_at=org.created_at,
    )


@router.post("/invitations", response_model=InvitationResponse, status_code=status.HTTP_201_CREATED)
def invite_member(
    payload: InviteMemberRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    role = db.scalar(select(Role).where(Role.name == payload.role_name))
    if not role:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role")

    raw_token = generate_opaque_token(24)
    now = datetime.now(timezone.utc)
    invite = OrganizationInvitation(
        organization_id=ctx.tenant_id,
        email=payload.email.lower().strip(),
        role_id=role.id,
        token_hash=hash_token(raw_token),
        invited_by_user_id=ctx.user.id,
        expires_at=now + timedelta(days=7),
    )
    db.add(invite)
    record_audit_log(
        db,
        action="organization.member_invited",
        resource_type="organization_invitation",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"email": invite.email, "role": payload.role_name},
    )
    db.commit()
    db.refresh(invite)

    return InvitationResponse(
        id=invite.id,
        email=invite.email,
        role_name=role.name,
        expires_at=invite.expires_at,
        invite_token=raw_token,
    )


@router.post("/invitations/accept", response_model=OrganizationSummary)
def accept_invitation(
    payload: AcceptInviteRequest,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    invite = db.scalar(
        select(OrganizationInvitation).where(OrganizationInvitation.token_hash == hash_token(payload.token))
    )
    now = datetime.now(timezone.utc)
    if not invite or invite.accepted_at is not None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid invitation token")

    exp = invite.expires_at.replace(tzinfo=timezone.utc) if invite.expires_at.tzinfo is None else invite.expires_at
    if exp <= now or invite.email.lower() != ctx.user.email.lower():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invitation expired or email mismatch")

    existing_member = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == invite.organization_id,
            OrganizationMember.user_id == ctx.user.id,
        )
    )
    if not existing_member:
        db.add(
            OrganizationMember(
                organization_id=invite.organization_id,
                user_id=ctx.user.id,
                role_id=invite.role_id,
                status="active",
            )
        )
    invite.accepted_at = now
    ctx.session.active_tenant_id = invite.organization_id

    record_audit_log(
        db,
        action="organization.invitation_accepted",
        resource_type="organization",
        resource_id=str(invite.organization_id),
        tenant_id=invite.organization_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
    )
    db.commit()

    org = db.get(Organization, invite.organization_id)
    role = db.get(Role, invite.role_id)
    return OrganizationSummary(
        id=org.id,
        name=org.name,
        slug=org.slug,
        gstin_masked=org.gstin_masked,
        industry=org.industry,
        country=org.country,
        role_name=role.name if role else None,
        created_at=org.created_at,
    )
