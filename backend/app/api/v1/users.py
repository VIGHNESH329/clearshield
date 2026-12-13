import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.middleware.security import get_client_ip
from app.models.identity import OrganizationMember, Permission, Role, RolePermission, User
from app.monitoring.detector import evaluate_detection_rules
from app.monitoring.logger import record_audit_log, record_security_event
from app.schemas.auth import MemberSummary, UpdateMemberRoleRequest
from app.security.deps import AuthContext, require_permission


router = APIRouter(prefix="/users", tags=["Users & RBAC"])


@router.get("/members", response_model=list[MemberSummary])
def list_organization_members(
    ctx: AuthContext = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
):
    members = db.scalars(
        select(OrganizationMember).where(OrganizationMember.organization_id == ctx.tenant_id)
    ).all()

    results: list[MemberSummary] = []
    for m in members:
        user = db.get(User, m.user_id)
        role = db.get(Role, m.role_id)
        if user and role:
            results.append(
                MemberSummary(
                    user_id=user.id,
                    email=user.email,
                    full_name=user.full_name,
                    role_name=role.name,
                    status=m.status,
                    mfa_enabled=bool(user.mfa_credential and user.mfa_credential.is_enabled),
                    last_login_at=user.last_login_at,
                )
            )
    return results


@router.put("/members/{target_user_id}/role", response_model=MemberSummary)
def update_member_role(
    target_user_id: uuid.UUID,
    payload: UpdateMemberRoleRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
):
    if target_user_id == ctx.user.id:
        ev = record_security_event(
            db,
            event_type="authz.privilege_escalation_attempt",
            category="authorization",
            severity="critical",
            message=f"User {ctx.user.email} attempted self-role modification to {payload.role_name}",
            tenant_id=ctx.tenant_id,
            user_id=ctx.user.id,
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
        )
        evaluate_detection_rules(db, event=ev)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Users cannot modify their own role assignment",
        )

    membership = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == ctx.tenant_id,
            OrganizationMember.user_id == target_user_id,
        )
    )
    if not membership:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization member not found")

    new_role = db.scalar(select(Role).where(Role.name == payload.role_name))
    if not new_role:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role name")

    old_role = db.get(Role, membership.role_id)
    membership.role_id = new_role.id

    target_user = db.get(User, target_user_id)
    record_audit_log(
        db,
        action="user.role_updated",
        resource_type="organization_member",
        resource_id=str(target_user_id),
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={
            "target_email": target_user.email if target_user else None,
            "old_role": old_role.name if old_role else None,
            "new_role": new_role.name,
        },
    )
    record_security_event(
        db,
        event_type="admin.role_changed",
        category="administration",
        severity="medium",
        message=f"Role for {target_user.email if target_user else target_user_id} changed to {new_role.name}",
        tenant_id=ctx.tenant_id,
        user_id=ctx.user.id,
        source_ip=get_client_ip(request),
        endpoint=request.url.path,
    )
    db.commit()

    return MemberSummary(
        user_id=target_user.id,
        email=target_user.email,
        full_name=target_user.full_name,
        role_name=new_role.name,
        status=membership.status,
        mfa_enabled=bool(target_user.mfa_credential and target_user.mfa_credential.is_enabled),
        last_login_at=target_user.last_login_at,
    )


@router.get("/roles")
def list_roles_and_permissions(
    ctx: AuthContext = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
):
    roles = db.scalars(select(Role).order_by(Role.name)).all()
    output = []
    for role in roles:
        perms = db.scalars(
            select(Permission.code)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .where(RolePermission.role_id == role.id)
            .order_by(Permission.code)
        ).all()
        output.append(
            {
                "id": str(role.id),
                "name": role.name,
                "description": role.description,
                "permissions": list(perms),
            }
        )
    return output
