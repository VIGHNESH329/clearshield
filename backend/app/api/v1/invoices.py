import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.database.session import get_db
from app.middleware.security import get_client_ip
from app.models.finance import Customer, Invoice, InvoiceItem
from app.monitoring.detector import evaluate_detection_rules
from app.monitoring.logger import record_audit_log, record_security_event
from app.schemas.finance import (
    GSTReportResponse,
    InvoiceCreateRequest,
    InvoiceItemResponse,
    InvoiceResponse,
    InvoiceUpdateRequest,
    PaginatedInvoicesResponse,
)
from app.security.deps import AuthContext, require_permission, verify_tenant_ownership
from app.services.finance_service import (
    build_gst_report,
    calculate_invoice_totals,
    validate_and_save_invoice_attachment,
)


router = APIRouter(prefix="/invoices", tags=["Invoices"])


def _to_invoice_response(inv: Invoice) -> InvoiceResponse:
    return InvoiceResponse(
        id=inv.id,
        tenant_id=inv.tenant_id,
        customer_id=inv.customer_id,
        customer_name=inv.customer.name if inv.customer else None,
        created_by_user_id=inv.created_by_user_id,
        invoice_number=inv.invoice_number,
        issue_date=inv.issue_date,
        due_date=inv.due_date,
        status=inv.status,
        supply_type=inv.supply_type,
        subtotal=inv.subtotal,
        cgst_amount=inv.cgst_amount,
        sgst_amount=inv.sgst_amount,
        igst_amount=inv.igst_amount,
        total_amount=inv.total_amount,
        notes=inv.notes,
        attachment_filename=inv.attachment_filename,
        items=[InvoiceItemResponse.model_validate(it) for it in inv.items],
        created_at=inv.created_at,
    )


@router.post("", response_model=InvoiceResponse, status_code=status.HTTP_201_CREATED)
def create_invoice(
    payload: InvoiceCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("invoices:write")),
    db: Session = Depends(get_db),
):
    customer = db.get(Customer, payload.customer_id)
    if not customer:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Customer not found")

    verify_tenant_ownership(
        db,
        ctx=ctx,
        resource_tenant_id=customer.tenant_id,
        resource_type="customer",
        resource_id=str(payload.customer_id),
        request=request,
    )

    if payload.due_date < payload.issue_date:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Due date cannot be earlier than issue date",
        )

    dup = db.scalar(
        select(Invoice).where(
            Invoice.tenant_id == ctx.tenant_id,
            Invoice.invoice_number == payload.invoice_number,
        )
    )
    if dup:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Invoice number already exists in this organization",
        )

    subtotal, cgst, sgst, igst, total, lines = calculate_invoice_totals(
        payload.items, payload.supply_type
    )

    inv = Invoice(
        tenant_id=ctx.tenant_id,
        customer_id=customer.id,
        created_by_user_id=ctx.user.id,
        invoice_number=payload.invoice_number,
        issue_date=payload.issue_date,
        due_date=payload.due_date,
        status=payload.status,
        supply_type=payload.supply_type,
        subtotal=subtotal,
        cgst_amount=cgst,
        sgst_amount=sgst,
        igst_amount=igst,
        total_amount=total,
        notes=payload.notes,
    )
    db.add(inv)
    db.flush()

    for line in lines:
        db.add(
            InvoiceItem(
                tenant_id=ctx.tenant_id,
                invoice_id=inv.id,
                **line,
            )
        )

    record_audit_log(
        db,
        action="invoice.created",
        resource_type="invoice",
        resource_id=str(inv.id),
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"invoice_number": inv.invoice_number, "total_amount": str(total)},
    )
    db.commit()

    loaded = db.scalar(
        select(Invoice)
        .options(selectinload(Invoice.items), selectinload(Invoice.customer))
        .where(Invoice.id == inv.id)
    )
    return _to_invoice_response(loaded)


@router.get("", response_model=PaginatedInvoicesResponse)
def list_invoices(
    page: int = Query(default=1, ge=1, le=1000),
    page_size: int = Query(default=20, ge=1, le=100),
    status_filter: str | None = Query(default=None, pattern=r"^(draft|issued|paid|overdue|cancelled)$"),
    search: str | None = Query(default=None, max_length=100),
    ctx: AuthContext = Depends(require_permission("invoices:read")),
    db: Session = Depends(get_db),
):
    stmt = (
        select(Invoice)
        .options(selectinload(Invoice.items), selectinload(Invoice.customer))
        .where(Invoice.tenant_id == ctx.tenant_id)
    )
    count_stmt = select(func.count(Invoice.id)).where(Invoice.tenant_id == ctx.tenant_id)

    if status_filter:
        stmt = stmt.where(Invoice.status == status_filter)
        count_stmt = count_stmt.where(Invoice.status == status_filter)

    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(Invoice.invoice_number.ilike(pattern))
        count_stmt = count_stmt.where(Invoice.invoice_number.ilike(pattern))

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(Invoice.issue_date.desc(), Invoice.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return PaginatedInvoicesResponse(
        items=[_to_invoice_response(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/gst-report", response_model=GSTReportResponse)
def get_gst_report(
    ctx: AuthContext = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
):
    return build_gst_report(db, ctx.tenant_id)


@router.get("/{invoice_id}", response_model=InvoiceResponse)
def get_invoice(
    invoice_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_permission("invoices:read")),
    db: Session = Depends(get_db),
):
    inv = db.scalar(
        select(Invoice)
        .options(selectinload(Invoice.items), selectinload(Invoice.customer))
        .where(Invoice.id == invoice_id)
    )
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invoice not found")

    verify_tenant_ownership(
        db,
        ctx=ctx,
        resource_tenant_id=inv.tenant_id,
        resource_type="invoice",
        resource_id=str(invoice_id),
        request=request,
    )

    # Object-level ownership check for standard employees (can read own invoices; managers/admins/analysts read all tenant invoices)
    if ctx.role_name == "employee" and inv.created_by_user_id != ctx.user.id:
        ev = record_security_event(
            db,
            event_type="authz.permission_denied",
            category="authorization",
            severity="medium",
            message=f"Employee {ctx.user.email} denied BOLA access to peer invoice {inv.invoice_number}",
            tenant_id=ctx.tenant_id,
            user_id=ctx.user.id,
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
            metadata={"invoice_id": str(inv.id), "owner_user_id": str(inv.created_by_user_id)},
        )
        evaluate_detection_rules(db, event=ev)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only view detailed records of invoices you created",
        )

    ev = record_security_event(
        db,
        event_type="invoice.accessed",
        category="data_access",
        severity="low",
        message=f"Invoice {inv.invoice_number} accessed by {ctx.user.email}",
        tenant_id=ctx.tenant_id,
        user_id=ctx.user.id,
        source_ip=get_client_ip(request),
        endpoint=request.url.path,
        metadata={"invoice_id": str(inv.id)},
    )
    evaluate_detection_rules(db, event=ev)
    db.commit()

    return _to_invoice_response(inv)


@router.put("/{invoice_id}", response_model=InvoiceResponse)
def update_invoice(
    invoice_id: uuid.UUID,
    payload: InvoiceUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("invoices:write")),
    db: Session = Depends(get_db),
):
    inv = db.scalar(
        select(Invoice)
        .options(selectinload(Invoice.items), selectinload(Invoice.customer))
        .where(Invoice.id == invoice_id)
    )
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invoice not found")

    verify_tenant_ownership(
        db,
        ctx=ctx,
        resource_tenant_id=inv.tenant_id,
        resource_type="invoice",
        resource_id=str(invoice_id),
        request=request,
    )

    if ctx.role_name == "employee" and inv.created_by_user_id != ctx.user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot modify another user's invoice")

    if payload.due_date is not None:
        if payload.due_date < inv.issue_date:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Due date before issue date")
        inv.due_date = payload.due_date
    if payload.status is not None:
        inv.status = payload.status
    if payload.notes is not None:
        inv.notes = payload.notes

    if payload.items is not None:
        subtotal, cgst, sgst, igst, total, lines = calculate_invoice_totals(payload.items, inv.supply_type)
        inv.items.clear()
        db.flush()
        for line in lines:
            inv.items.append(InvoiceItem(tenant_id=ctx.tenant_id, invoice_id=inv.id, **line))
        inv.subtotal = subtotal
        inv.cgst_amount = cgst
        inv.sgst_amount = sgst
        inv.igst_amount = igst
        inv.total_amount = total

    record_audit_log(
        db,
        action="invoice.updated",
        resource_type="invoice",
        resource_id=str(inv.id),
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"status": inv.status, "total_amount": str(inv.total_amount)},
    )
    db.commit()

    reloaded = db.scalar(
        select(Invoice)
        .options(selectinload(Invoice.items), selectinload(Invoice.customer))
        .where(Invoice.id == inv.id)
    )
    return _to_invoice_response(reloaded)


@router.delete("/{invoice_id}", status_code=status.HTTP_200_OK)
def delete_invoice(
    invoice_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_permission("invoices:delete")),
    db: Session = Depends(get_db),
):
    inv = db.get(Invoice, invoice_id)
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invoice not found")

    verify_tenant_ownership(
        db,
        ctx=ctx,
        resource_tenant_id=inv.tenant_id,
        resource_type="invoice",
        resource_id=str(invoice_id),
        request=request,
    )

    invoice_num = inv.invoice_number
    db.delete(inv)
    record_audit_log(
        db,
        action="invoice.deleted",
        resource_type="invoice",
        resource_id=str(invoice_id),
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"invoice_number": invoice_num},
    )
    db.commit()
    return {"status": "deleted", "invoice_id": str(invoice_id)}


@router.post("/{invoice_id}/attachment", response_model=InvoiceResponse)
async def upload_invoice_attachment(
    invoice_id: uuid.UUID,
    request: Request,
    file: UploadFile = File(...),
    ctx: AuthContext = Depends(require_permission("invoices:write")),
    db: Session = Depends(get_db),
):
    inv = db.scalar(
        select(Invoice)
        .options(selectinload(Invoice.items), selectinload(Invoice.customer))
        .where(Invoice.id == invoice_id)
    )
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invoice not found")

    verify_tenant_ownership(
        db,
        ctx=ctx,
        resource_tenant_id=inv.tenant_id,
        resource_type="invoice",
        resource_id=str(invoice_id),
        request=request,
    )

    saved_name = await validate_and_save_invoice_attachment(ctx.tenant_id, inv.id, file)
    inv.attachment_filename = saved_name
    record_audit_log(
        db,
        action="invoice.attachment_uploaded",
        resource_type="invoice",
        resource_id=str(inv.id),
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        details={"saved_filename": saved_name},
    )
    db.commit()
    db.refresh(inv)
    return _to_invoice_response(inv)
