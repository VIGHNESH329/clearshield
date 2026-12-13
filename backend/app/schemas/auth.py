from datetime import datetime
from typing import List, Optional
import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class StrictModel(BaseModel):
    """Base schema rejecting unknown fields to prevent mass-assignment attacks."""
    model_config = ConfigDict(extra="forbid", from_attributes=True)


class RegisterRequest(StrictModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    organization_name: Optional[str] = Field(default=None, min_length=2, max_length=180)
    invite_token: Optional[str] = Field(default=None, min_length=16, max_length=256)

    @field_validator("password")
    @classmethod
    def validate_password_complexity(cls, v: str) -> str:
        has_upper = any(c.isupper() for c in v)
        has_lower = any(c.islower() for c in v)
        has_digit = any(c.isdigit() for c in v)
        has_special = any(not c.isalnum() for c in v)
        if not (has_upper and has_lower and has_digit and has_special):
            raise ValueError(
                "Password must contain uppercase, lowercase, digit, and special character"
            )
        return v


class LoginRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class MFAVerifyRequest(StrictModel):
    code: str = Field(min_length=6, max_length=20)


class SwitchTenantRequest(StrictModel):
    organization_id: uuid.UUID


class OrganizationCreateRequest(StrictModel):
    name: str = Field(min_length=2, max_length=180)
    gstin: Optional[str] = Field(default=None, pattern=r"^[0-9A-Z]{15}$")
    industry: str = Field(default="Financial Services", min_length=2, max_length=100)
    country: str = Field(default="India", min_length=2, max_length=64)


class InviteMemberRequest(StrictModel):
    email: EmailStr
    role_name: str = Field(pattern=r"^(org_admin|security_analyst|finance_manager|employee)$")


class AcceptInviteRequest(StrictModel):
    token: str = Field(min_length=16, max_length=256)


class UpdateMemberRoleRequest(StrictModel):
    role_name: str = Field(pattern=r"^(org_admin|security_analyst|finance_manager|employee)$")


class RolePermissionUpdateRequest(StrictModel):
    permission_codes: List[str]


class OrganizationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    gstin_masked: Optional[str] = None
    industry: str
    country: str
    role_name: Optional[str] = None
    created_at: datetime


class UserProfileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    is_active: bool
    is_platform_admin: bool
    mfa_enabled: bool
    mfa_verified: bool
    active_tenant_id: Optional[uuid.UUID] = None
    active_role: Optional[str] = None
    permissions: List[str] = []
    organizations: List[OrganizationSummary] = []
    csrf_token: Optional[str] = None


class AuthResponse(BaseModel):
    status: str
    mfa_required: bool = False
    user: UserProfileResponse


class MFASetupResponse(BaseModel):
    provisioning_uri: str
    secret: str
    recovery_codes: List[str]


class MemberSummary(BaseModel):
    user_id: uuid.UUID
    email: EmailStr
    full_name: str
    role_name: str
    status: str
    mfa_enabled: bool
    last_login_at: Optional[datetime] = None


class InvitationResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    role_name: str
    expires_at: datetime
    invite_token: str
