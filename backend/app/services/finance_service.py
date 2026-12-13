from decimal import Decimal
from pathlib import Path
import re
import uuid

from fastapi import HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.finance import Customer, Invoice, InvoiceItem
from app.schemas.finance import GSTReportResponse, GSTSlabSummary, InvoiceItemCreate


ALLOWED_UPLOAD_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg"}
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB


def calculate_invoice_totals(
    items: list[InvoiceItemCreate],
    supply_type: str,
) -> tuple[Decimal, Decimal, Decimal, Decimal, Decimal, list[dict]]:
    subtotal = Decimal("0.00")
    cgst_total = Decimal("0.00")
    sgst_total = Decimal("0.00")
    igst_total = Decimal("0.00")
    computed_lines: list[dict] = []

    for idx, item in enumerate(items, start=1):
        base_amt = (item.quantity * item.unit_price).quantize(Decimal("0.01"))
        tax_amt = (base_amt * item.gst_rate / Decimal("100")).quantize(Decimal("0.01"))
        subtotal += base_amt
        if supply_type == "intra_state":
            half_tax = (tax_amt / Decimal("2")).quantize(Decimal("0.01"))
            cgst_total += half_tax
            sgst_total += tax_amt - half_tax
        else:
            igst_total += tax_amt

        computed_lines.append(
            {
                "line_order": idx,
                "description": item.description.strip(),
                "hsn_sac_code": item.hsn_sac_code,
                "quantity": item.quantity,
                "unit_price": item.unit_price,
                "gst_rate": item.gst_rate,
                "line_total": (base_amt + tax_amt).quantize(Decimal("0.01")),
            }
        )

    total = (subtotal + cgst_total + sgst_total + igst_total).quantize(Decimal("0.01"))
    return subtotal, cgst_total, sgst_total, igst_total, total, computed_lines


async def validate_and_save_invoice_attachment(
    tenant_id: uuid.UUID,
    invoice_id: uuid.UUID,
    file: UploadFile,
) -> str:
    """Validate uploaded file extension, magic bytes, and size; store with safe UUID filename."""
    original_name = Path(file.filename or "").name
    ext = Path(original_name).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Only PDF, PNG, and JPG attachments are allowed.",
        )

    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Attachment exceeds 2 MB size limit.",
        )

    # Magic-byte signature verification
    valid_signature = (
        (ext == ".pdf" and content.startswith(b"%PDF-"))
        or (ext == ".png" and content.startswith(b"\x89PNG\r\n\x1a\n"))
        or (ext in {".jpg", ".jpeg"} and content.startswith(b"\xff\xd8\xff"))
    )
    if not valid_signature:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File content does not match declared file signature.",
        )

    safe_stem = re.sub(r"[^A-Za-z0-9_-]", "_", Path(original_name).stem)[:40] or "attachment"
    safe_filename = f"{invoice_id}_{uuid.uuid4().hex[:8]}_{safe_stem}{ext}"

    storage_root = Path(get_settings().SIMULATED_STORAGE_ROOT).resolve()
    tenant_dir = (storage_root / str(tenant_id)).resolve()
    if storage_root not in tenant_dir.parents and tenant_dir != storage_root:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid storage path")

    tenant_dir.mkdir(parents=True, exist_ok=True)
    target_path = (tenant_dir / safe_filename).resolve()
    if tenant_dir not in target_path.parents:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid file path")

    target_path.write_bytes(content)
    return safe_filename


def build_gst_report(db: Session, tenant_id: uuid.UUID) -> GSTReportResponse:
    invoices = db.scalars(
        select(Invoice).where(Invoice.tenant_id == tenant_id, Invoice.status != "cancelled")
    ).all()

    slab_map: dict[Decimal, dict] = {}
    total_taxable = Decimal("0.00")
    total_cgst = Decimal("0.00")
    total_sgst = Decimal("0.00")
    total_igst = Decimal("0.00")

    for inv in invoices:
        total_taxable += inv.subtotal
        total_cgst += inv.cgst_amount
        total_sgst += inv.sgst_amount
        total_igst += inv.igst_amount

        items = db.scalars(select(InvoiceItem).where(InvoiceItem.invoice_id == inv.id)).all()
        seen_rates = set()
        for item in items:
            rate = item.gst_rate
            base = (item.quantity * item.unit_price).quantize(Decimal("0.01"))
            tax = (base * rate / Decimal("100")).quantize(Decimal("0.01"))
            entry = slab_map.setdefault(
                rate,
                {
                    "taxable": Decimal("0.00"),
                    "cgst": Decimal("0.00"),
                    "sgst": Decimal("0.00"),
                    "igst": Decimal("0.00"),
                    "count": 0,
                },
            )
            entry["taxable"] += base
            if inv.supply_type == "intra_state":
                half = (tax / Decimal("2")).quantize(Decimal("0.01"))
                entry["cgst"] += half
                entry["sgst"] += tax - half
            else:
                entry["igst"] += tax
            if rate not in seen_rates:
                entry["count"] += 1
                seen_rates.add(rate)

    slabs = [
        GSTSlabSummary(
            gst_rate=rate,
            taxable_value=vals["taxable"],
            cgst=vals["cgst"],
            sgst=vals["sgst"],
            igst=vals["igst"],
            invoice_count=vals["count"],
        )
        for rate, vals in sorted(slab_map.items(), key=lambda x: x[0])
    ]
    total_tax = total_cgst + total_sgst + total_igst
    return GSTReportResponse(
        tenant_id=tenant_id,
        period_label="Current Active Filing Simulation",
        total_invoices=len(invoices),
        total_taxable_value=total_taxable,
        total_cgst=total_cgst,
        total_sgst=total_sgst,
        total_igst=total_igst,
        total_tax=total_tax,
        total_invoice_value=total_taxable + total_tax,
        slabs=slabs,
        simulation_notice="SIMULATED GST COMPLIANCE REPORT: Synthetic records only; not connected to GSTN or government APIs.",
    )
