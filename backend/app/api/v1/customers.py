import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.middleware.security import get_client_ip
from app.models.finance import Customer
from app.monitoring.logger import record_audit_log
from app.schemas.finance import (
    CustomerCreateRequest,
    CustomerResponse,
    PaginatedCustomersResponse,
)
from app.security.crypto import encrypt_sensitive_value
from app.security.deps import AuthContext, require_permission, verify_tenant_ownership
from app.services.seed_service import mask_gstin


router = APIRouter(prefix="/customers", tags=["Customers"])


@router.post("", response_model=CustomerResponse, status_code=status.HTTP_201_CREATED)
def create_customer(
    payload: CustomerCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("customers:write")),
    db: Session = Depends(get_db),
):
    email = payload.email.lower().strip()
    existing = db.scalar(
        select(Customer).where(Customer.tenant_id == ctx.tenant_id, Customer.email == email)
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Customer with this email already exists in the organization",
        )

    customer = Customer(
        tenant_id=ctx.tenant_id,
        created_by_user_id=ctx.user.id,
        name=payload.name.strip(),
        email=email,
        phone=payload.phone,
        gstin_encrypted=encrypt_sensitive_value(payload.gstin) if payload.gstin else None,
        gstin_masked=mask_gstin(payload.gstin) if payload.gstin else None,
        state_code=payload.state_code,
        billing_address=payload.billing_address.strip(),
    )
    db.add(customer)
    db.flush()

    record_audit_log(
        db,
        action="customer.created",
        resource_type="customer",
        resource_id=str(customer.id),
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"name": customer.name},
    )
    db.commit()
    db.refresh(customer)
    return CustomerResponse.model_validate(customer)


@router.get("", response_model=PaginatedCustomersResponse)
def list_customers(
    page: int = Query(default=1, ge=1, le=1000),
    page_size: int = Query(default=20, ge=1, le=100),
    search: str | None = Query(default=None, max_length=100),
    ctx: AuthContext = Depends(require_permission("customers:read")),
    db: Session = Depends(get_db),
):
    base_stmt = select(Customer).where(Customer.tenant_id == ctx.tenant_id)
    count_stmt = select(func.count(Customer.id)).where(Customer.tenant_id == ctx.tenant_id)

    if search:
        pattern = f"%{search.strip()}%"
        base_stmt = base_stmt.where(Customer.name.ilike(pattern) | Customer.email.ilike(pattern))
        count_stmt = count_stmt.where(Customer.name.ilike(pattern) | Customer.email.ilike(pattern))

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        base_stmt.order_by(Customer.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return PaginatedCustomersResponse(
        items=[CustomerResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{customer_id}", response_model=CustomerResponse)
def get_customer(
    customer_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_permission("customers:read")),
    db: Session = Depends(get_db),
):
    customer = db.get(Customer, customer_id)
    if not customer:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Customer not found")

    verify_tenant_ownership(
        db,
        ctx=ctx,
        resource_tenant_id=customer.tenant_id,
        resource_type="customer",
        resource_id=str(customer_id),
        request=request,
    )
    return CustomerResponse.model_validate(customer)
