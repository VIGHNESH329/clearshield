from datetime import datetime, timedelta, timezone
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.middleware.security import get_client_ip
from app.models.identity import (
    MFACredential,
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    Permission,
    Role,
    RolePermission,
    Session as UserSession,
    User,
)
from app.monitoring.detector import evaluate_detection_rules
from app.monitoring.logger import record_audit_log, record_security_event
from app.schemas.auth import (
    AuthResponse,
    LoginRequest,
    MFASetupResponse,
    MFAVerifyRequest,
    OrganizationSummary,
    RegisterRequest,
    SwitchTenantRequest,
    UserProfileResponse,
)
from app.security.crypto import (
    build_totp_uri,
    consume_recovery_code,
    decrypt_sensitive_value,
    encrypt_sensitive_value,
    generate_opaque_token,
    generate_recovery_codes,
    generate_totp_secret,
    hash_password,
    hash_recovery_codes,
    hash_token,
    verify_password,
    verify_totp_code,
)
from app.security.deps import (
    AuthContext,
    get_auth_context_allow_pending_mfa,
    get_current_auth_context,
)
from app.services.seed_service import ensure_rbac_seeded


router = APIRouter(prefix="/auth", tags=["Authentication"])


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60] or "org"
    return f"{base}-{uuid.uuid4().hex[:6]}"


def _set_auth_cookies(response: Response, session_token: str, csrf_token: str) -> None:
    settings = get_settings()
    max_age = settings.SESSION_TTL_MINUTES * 60
    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=session_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,  # Readable by SPA JS to echo in X-CSRF-Token header
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=max_age,
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(key=settings.SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(key=settings.CSRF_COOKIE_NAME, path="/")


def _create_session(
    db: Session,
    *,
    user: User,
    active_tenant_id: uuid.UUID | None,
    mfa_verified: bool,
    request: Request,
) -> tuple[UserSession, str, str]:
    settings = get_settings()
    raw_session_token = generate_opaque_token(32)
    raw_csrf_token = generate_opaque_token(24)
    now = datetime.now(timezone.utc)
    sess = UserSession(
        user_id=user.id,
        active_tenant_id=active_tenant_id,
        token_hash=hash_token(raw_session_token),
        csrf_token_hash=hash_token(raw_csrf_token),
        mfa_verified=mfa_verified,
        ip_address=get_client_ip(request),
        user_agent=(request.headers.get("user-agent") or "")[:512],
        expires_at=now + timedelta(minutes=settings.SESSION_TTL_MINUTES),
        last_seen_at=now,
    )
    db.add(sess)
    db.flush()
    return sess, raw_session_token, raw_csrf_token


def build_user_profile(
    db: Session,
    user: User,
    active_tenant_id: uuid.UUID | None,
    mfa_verified: bool,
    csrf_token: str | None = None,
) -> UserProfileResponse:
    memberships = db.scalars(
        select(OrganizationMember).where(
            OrganizationMember.user_id == user.id,
            OrganizationMember.status == "active",
        )
    ).all()

    orgs: list[OrganizationSummary] = []
    active_role: str | None = None
    permissions: list[str] = []

    for m in memberships:
        org = db.get(Organization, m.organization_id)
        role = db.get(Role, m.role_id)
        if org and org.is_active:
            orgs.append(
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
            if active_tenant_id and org.id == active_tenant_id and role:
                active_role = role.name
                permissions = list(
                    db.scalars(
                        select(Permission.code)
                        .join(RolePermission, RolePermission.permission_id == Permission.id)
                        .where(RolePermission.role_id == role.id)
                    ).all()
                )

    mfa_enabled = bool(user.mfa_credential and user.mfa_credential.is_enabled)
    return UserProfileResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        is_active=user.is_active,
        is_platform_admin=user.is_platform_admin,
        mfa_enabled=mfa_enabled,
        mfa_verified=mfa_verified,
        active_tenant_id=active_tenant_id,
        active_role=active_role,
        permissions=sorted(permissions),
        organizations=orgs,
        csrf_token=csrf_token,
    )


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    role_map = ensure_rbac_seeded(db)
    email = payload.email.lower().strip()

    existing = db.scalar(select(User).where(User.email == email))
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered")

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        is_active=True,
        is_platform_admin=False,
    )
    db.add(user)
    db.flush()

    active_tenant_id: uuid.UUID | None = None

    if payload.invite_token:
        token_digest = hash_token(payload.invite_token)
        invite = db.scalar(
            select(OrganizationInvitation).where(OrganizationInvitation.token_hash == token_digest)
        )
        now = datetime.now(timezone.utc)
        exp = invite.expires_at.replace(tzinfo=timezone.utc) if invite and invite.expires_at.tzinfo is None else (invite.expires_at if invite else None)
        if not invite or invite.accepted_at is not None or (exp and exp <= now) or invite.email.lower() != email:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired invitation token")
        db.add(
            OrganizationMember(
                organization_id=invite.organization_id,
                user_id=user.id,
                role_id=invite.role_id,
                status="active",
            )
        )
        invite.accepted_at = now
        active_tenant_id = invite.organization_id
    elif payload.organization_name:
        org = Organization(
            name=payload.organization_name.strip(),
            slug=_slugify(payload.organization_name),
        )
        db.add(org)
        db.flush()
        db.add(
            OrganizationMember(
                organization_id=org.id,
                user_id=user.id,
                role_id=role_map["org_admin"].id,
                status="active",
            )
        )
        active_tenant_id = org.id

    _, raw_session, raw_csrf = _create_session(
        db,
        user=user,
        active_tenant_id=active_tenant_id,
        mfa_verified=True,
        request=request,
    )
    _set_auth_cookies(response, raw_session, raw_csrf)

    client_ip = get_client_ip(request)
    record_audit_log(
        db,
        action="user.registered",
        resource_type="user",
        resource_id=str(user.id),
        tenant_id=active_tenant_id,
        actor_user_id=user.id,
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    record_security_event(
        db,
        event_type="auth.register_success",
        category="authentication",
        severity="low",
        message=f"User {user.email} registered",
        tenant_id=active_tenant_id,
        user_id=user.id,
        source_ip=client_ip,
        endpoint=request.url.path,
    )
    db.commit()

    profile = build_user_profile(db, user, active_tenant_id, True, csrf_token=raw_csrf)
    return AuthResponse(status="authenticated", mfa_required=False, user=profile)


@router.post("/login", response_model=AuthResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    settings = get_settings()
    email = payload.email.lower().strip()
    client_ip = get_client_ip(request)
    now = datetime.now(timezone.utc)

    user = db.scalar(select(User).where(User.email == email))
    if user and user.locked_until:
        locked_until = user.locked_until.replace(tzinfo=timezone.utc) if user.locked_until.tzinfo is None else user.locked_until
        if locked_until > now:
            ev = record_security_event(
                db,
                event_type="auth.account_locked_attempt",
                category="authentication",
                severity="high",
                message=f"Login attempted on locked account {email}",
                user_id=user.id,
                source_ip=client_ip,
                endpoint=request.url.path,
            )
            evaluate_detection_rules(db, event=ev)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account temporarily locked due to repeated failed login attempts.",
            )

    if not user or not verify_password(payload.password, user.password_hash):
        tenant_id = None
        if user:
            user.failed_login_attempts += 1
            membership = db.scalar(
                select(OrganizationMember).where(
                    OrganizationMember.user_id == user.id,
                    OrganizationMember.status == "active",
                )
            )
            tenant_id = membership.organization_id if membership else None
            if user.failed_login_attempts >= settings.LOCKOUT_THRESHOLD:
                user.locked_until = now + timedelta(minutes=settings.LOCKOUT_DURATION_MINUTES)
                lock_ev = record_security_event(
                    db,
                    event_type="auth.account_lockout",
                    category="authentication",
                    severity="high",
                    message=f"Account {email} locked after {user.failed_login_attempts} failed attempts",
                    tenant_id=tenant_id,
                    user_id=user.id,
                    source_ip=client_ip,
                    endpoint=request.url.path,
                )
                evaluate_detection_rules(db, event=lock_ev)

        ev = record_security_event(
            db,
            event_type="auth.login_failed",
            category="authentication",
            severity="medium",
            message=f"Failed login attempt for {email}",
            tenant_id=tenant_id,
            user_id=user.id if user else None,
            source_ip=client_ip,
            endpoint=request.url.path,
        )
        evaluate_detection_rules(db, event=ev)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    # Rotate any existing pre-auth session cookie if present
    prior_cookie = request.cookies.get(settings.SESSION_COOKIE_NAME)
    if prior_cookie:
        prior_session = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(prior_cookie)))
        if prior_session and prior_session.revoked_at is None:
            prior_session.revoked_at = now

    previous_ip = user.last_login_ip
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = client_ip

    membership = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.user_id == user.id,
            OrganizationMember.status == "active",
        )
    )
    active_tenant_id = membership.organization_id if membership else None

    mfa_enabled = bool(user.mfa_credential and user.mfa_credential.is_enabled)
    mfa_verified = not mfa_enabled

    _, raw_session, raw_csrf = _create_session(
        db,
        user=user,
        active_tenant_id=active_tenant_id,
        mfa_verified=mfa_verified,
        request=request,
    )
    _set_auth_cookies(response, raw_session, raw_csrf)

    ev = record_security_event(
        db,
        event_type="auth.login_success",
        category="authentication",
        severity="low",
        message=f"User {user.email} logged in (MFA pending: {mfa_enabled})",
        tenant_id=active_tenant_id,
        user_id=user.id,
        source_ip=client_ip,
        endpoint=request.url.path,
    )
    evaluate_detection_rules(db, event=ev, previous_ip=previous_ip)
    record_audit_log(
        db,
        action="user.login",
        resource_type="session",
        tenant_id=active_tenant_id,
        actor_user_id=user.id,
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent"),
        details={"mfa_required": mfa_enabled},
    )
    db.commit()

    profile = build_user_profile(db, user, active_tenant_id, mfa_verified, csrf_token=raw_csrf)
    return AuthResponse(
        status="mfa_required" if mfa_enabled else "authenticated",
        mfa_required=mfa_enabled,
        user=profile,
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_auth_context_allow_pending_mfa),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    ctx.session.revoked_at = now
    record_audit_log(
        db,
        action="user.logout",
        resource_type="session",
        resource_id=str(ctx.session.id),
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
    )
    record_security_event(
        db,
        event_type="auth.logout",
        category="authentication",
        severity="low",
        message=f"User {ctx.user.email} logged out and session invalidated",
        tenant_id=ctx.tenant_id,
        user_id=ctx.user.id,
        source_ip=get_client_ip(request),
        endpoint=request.url.path,
    )
    db.commit()
    _clear_auth_cookies(response)
    return {"status": "logged_out"}


@router.post("/mfa/setup", response_model=MFASetupResponse)
def setup_mfa(
    ctx: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    secret = generate_totp_secret()
    recovery_codes = generate_recovery_codes(8)

    cred = db.scalar(select(MFACredential).where(MFACredential.user_id == ctx.user.id))
    if not cred:
        cred = MFACredential(
            user_id=ctx.user.id,
            totp_secret_encrypted=encrypt_sensitive_value(secret),
            recovery_codes_hash_json=hash_recovery_codes(recovery_codes),
            is_enabled=False,
        )
        db.add(cred)
    else:
        cred.totp_secret_encrypted = encrypt_sensitive_value(secret)
        cred.recovery_codes_hash_json = hash_recovery_codes(recovery_codes)
        cred.is_enabled = False

    record_audit_log(
        db,
        action="user.mfa_setup_initiated",
        resource_type="mfa_credential",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
    )
    db.commit()

    return MFASetupResponse(
        provisioning_uri=build_totp_uri(secret, ctx.user.email),
        secret=secret,
        recovery_codes=recovery_codes,
    )


@router.post("/mfa/verify", response_model=AuthResponse)
def verify_mfa(
    payload: MFAVerifyRequest,
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_auth_context_allow_pending_mfa),
    db: Session = Depends(get_db),
):
    cred = db.scalar(select(MFACredential).where(MFACredential.user_id == ctx.user.id))
    if not cred:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not configured")

    secret = decrypt_sensitive_value(cred.totp_secret_encrypted)
    valid = verify_totp_code(secret, payload.code)
    used_recovery = False

    if not valid:
        matched, updated_json = consume_recovery_code(cred.recovery_codes_hash_json, payload.code)
        if matched:
            valid = True
            used_recovery = True
            cred.recovery_codes_hash_json = updated_json

    if not valid:
        ev = record_security_event(
            db,
            event_type="auth.mfa_failed",
            category="authentication",
            severity="high",
            message=f"Invalid MFA verification code for {ctx.user.email}",
            tenant_id=ctx.tenant_id,
            user_id=ctx.user.id,
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
        )
        evaluate_detection_rules(db, event=ev)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA or recovery code")

    now = datetime.now(timezone.utc)
    if not cred.is_enabled:
        cred.is_enabled = True
        cred.verified_at = now

    # Rotate session on MFA verification (session fixation defense)
    ctx.session.revoked_at = now
    _, raw_session, raw_csrf = _create_session(
        db,
        user=ctx.user,
        active_tenant_id=ctx.tenant_id,
        mfa_verified=True,
        request=request,
    )
    _set_auth_cookies(response, raw_session, raw_csrf)

    record_audit_log(
        db,
        action="user.mfa_verified",
        resource_type="mfa_credential",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"used_recovery_code": used_recovery},
    )
    record_security_event(
        db,
        event_type="auth.mfa_success",
        category="authentication",
        severity="low",
        message=f"MFA verified for {ctx.user.email} (session rotated)",
        tenant_id=ctx.tenant_id,
        user_id=ctx.user.id,
        source_ip=get_client_ip(request),
        endpoint=request.url.path,
    )
    db.commit()

    profile = build_user_profile(db, ctx.user, ctx.tenant_id, True, csrf_token=raw_csrf)
    return AuthResponse(status="authenticated", mfa_required=False, user=profile)


@router.get("/me", response_model=UserProfileResponse)
def get_me(
    request: Request,
    ctx: AuthContext = Depends(get_auth_context_allow_pending_mfa),
    db: Session = Depends(get_db),
):
    csrf_cookie = request.cookies.get(get_settings().CSRF_COOKIE_NAME)
    return build_user_profile(
        db,
        ctx.user,
        ctx.tenant_id,
        ctx.session.mfa_verified,
        csrf_token=csrf_cookie,
    )


@router.post("/switch-tenant", response_model=UserProfileResponse)
def switch_tenant(
    payload: SwitchTenantRequest,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
):
    membership = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == payload.organization_id,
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
            message=f"User {ctx.user.email} attempted to switch to unauthorized tenant {payload.organization_id}",
            tenant_id=ctx.tenant_id,
            user_id=ctx.user.id,
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
        )
        evaluate_detection_rules(db, event=ev)
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of target organization")

    ctx.session.active_tenant_id = payload.organization_id
    record_audit_log(
        db,
        action="tenant.switched",
        resource_type="organization",
        resource_id=str(payload.organization_id),
        tenant_id=payload.organization_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
    )
    db.commit()

    csrf_cookie = request.cookies.get(get_settings().CSRF_COOKIE_NAME)
    return build_user_profile(db, ctx.user, payload.organization_id, ctx.session.mfa_verified, csrf_token=csrf_cookie)
