from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional, Set
import uuid

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.core.config import get_settings
from app.database.session import get_db
from app.middleware.security import get_client_ip
from app.models.identity import Organization, OrganizationMember, Permission, Role, RolePermission, Session as UserSession, User
from app.monitoring.detector import evaluate_detection_rules
from app.monitoring.logger import record_security_event
from app.security.crypto import constant_time_compare, hash_token


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class AuthContext:
    user: User
    session: UserSession
    tenant_id: Optional[uuid.UUID]
    role_name: Optional[str]
    permissions: Set[str]


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def get_current_auth_context(
    request: Request,
    db: DBSession = Depends(get_db),
    require_mfa: bool = True,
) -> AuthContext:
    settings = get_settings()
    raw_session_token = request.cookies.get(settings.SESSION_COOKIE_NAME)
    if not raw_session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

    token_digest = hash_token(raw_session_token)
    session_obj = db.scalar(select(UserSession).where(UserSession.token_hash == token_digest))
    now = datetime.now(timezone.utc)

    if not session_obj or session_obj.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked session")

    if _ensure_utc(session_obj.expires_at) <= now:
        session_obj.revoked_at = now
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")

    user = db.get(User, session_obj.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account inactive or not found")

    # CSRF double-submit check on all state-changing cookie-authenticated requests
    if request.method.upper() not in SAFE_METHODS:
        csrf_header = request.headers.get("X-CSRF-Token")
        csrf_cookie = request.cookies.get(settings.CSRF_COOKIE_NAME)
        if not csrf_header or not csrf_cookie:
            event = record_security_event(
                db,
                event_type="security.csrf_missing",
                category="web_security",
                severity="high",
                message=f"Blocked state-changing request without CSRF token to {request.url.path}",
                tenant_id=session_obj.active_tenant_id,
                user_id=user.id,
                source_ip=get_client_ip(request),
                endpoint=request.url.path,
            )
            evaluate_detection_rules(db, event=event)
            db.commit()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token validation failed")

        if not constant_time_compare(csrf_header, csrf_cookie) or not constant_time_compare(
            hash_token(csrf_header), session_obj.csrf_token_hash
        ):
            event = record_security_event(
                db,
                event_type="security.csrf_mismatch",
                category="web_security",
                severity="high",
                message=f"Blocked state-changing request with invalid CSRF token to {request.url.path}",
                tenant_id=session_obj.active_tenant_id,
                user_id=user.id,
                source_ip=get_client_ip(request),
                endpoint=request.url.path,
            )
            evaluate_detection_rules(db, event=event)
            db.commit()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token validation failed")

    # Enforce MFA completion when enabled on account
    if require_mfa and user.mfa_credential and user.mfa_credential.is_enabled and not session_obj.mfa_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA verification required to access this resource",
        )

    # Resolve active tenant membership and RBAC permissions server-side
    tenant_id = session_obj.active_tenant_id
    role_name: Optional[str] = None
    permissions: Set[str] = set()

    if tenant_id is not None:
        membership = db.scalar(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == tenant_id,
                OrganizationMember.user_id == user.id,
                OrganizationMember.status == "active",
            )
        )
        if not membership:
            # Never trust stale or tampered tenant_id
            tenant_id = None
            session_obj.active_tenant_id = None
        else:
            role = db.get(Role, membership.role_id)
            if role:
                role_name = role.name
                perm_rows = db.scalars(
                    select(Permission.code)
                    .join(RolePermission, RolePermission.permission_id == Permission.id)
                    .where(RolePermission.role_id == role.id)
                ).all()
                permissions = set(perm_rows)

    session_obj.last_seen_at = now
    db.commit()

    return AuthContext(
        user=user,
        session=session_obj,
        tenant_id=tenant_id,
        role_name=role_name,
        permissions=permissions,
    )


def get_auth_context_allow_pending_mfa(
    request: Request,
    db: DBSession = Depends(get_db),
) -> AuthContext:
    return get_current_auth_context(request=request, db=db, require_mfa=False)


def require_tenant(ctx: AuthContext = Depends(get_current_auth_context)) -> AuthContext:
    if ctx.tenant_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active organization membership required",
        )
    return ctx


def require_permission(permission_code: str) -> Callable:
    def _dependency(
        request: Request,
        ctx: AuthContext = Depends(require_tenant),
        db: DBSession = Depends(get_db),
    ) -> AuthContext:
        if permission_code not in ctx.permissions:
            is_escalation = permission_code.startswith(("users:", "roles:", "security:", "compliance:"))
            event = record_security_event(
                db,
                event_type="authz.privilege_escalation_attempt" if is_escalation else "authz.permission_denied",
                category="authorization",
                severity="high" if is_escalation else "medium",
                message=(
                    f"Permission '{permission_code}' denied for role '{ctx.role_name}' "
                    f"on {request.method} {request.url.path}"
                ),
                tenant_id=ctx.tenant_id,
                user_id=ctx.user.id,
                source_ip=get_client_ip(request),
                endpoint=request.url.path,
                metadata={"required_permission": permission_code, "actual_role": ctx.role_name},
            )
            evaluate_detection_rules(db, event=event)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation",
            )
        return ctx

    return _dependency


def verify_tenant_ownership(
    db: DBSession,
    *,
    ctx: AuthContext,
    resource_tenant_id: uuid.UUID,
    resource_type: str,
    resource_id: str,
    request: Request,
) -> None:
    """Enforce multi-tenant isolation and log cross-tenant access probes."""
    if ctx.tenant_id != resource_tenant_id:
        event = record_security_event(
            db,
            event_type="tenant.cross_tenant_access_attempt",
            category="tenant_isolation",
            severity="critical",
            message=(
                f"Cross-tenant access attempt on {resource_type}:{resource_id} "
                f"by user {ctx.user.email} (active tenant {ctx.tenant_id}, target tenant {resource_tenant_id})"
            ),
            tenant_id=ctx.tenant_id,
            user_id=ctx.user.id,
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
            metadata={
                "resource_type": resource_type,
                "resource_id": resource_id,
                "target_tenant_id": str(resource_tenant_id),
            },
        )
        evaluate_detection_rules(db, event=event)
        db.commit()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"{resource_type} not found")
