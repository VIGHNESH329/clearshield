from datetime import date, datetime
from decimal import Decimal
from typing import List, Optional
import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.schemas.auth import StrictModel


class CustomerCreateRequest(StrictModel):
    name: str = Field(min_length=2, max_length=200)
    email: EmailStr
    phone: Optional[str] = Field(default=None, pattern=r"^[0-9+\-\s]{7,20}$")
    gstin: Optional[str] = Field(default=None, pattern=r"^[0-9A-Z]{15}$")
    state_code: str = Field(default="27", pattern=r"^[0-9]{2}$")
    billing_address: str = Field(default="", max_length=500)


class CustomerResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    email: EmailStr
    phone: Optional[str] = None
    gstin_masked: Optional[str] = None
    state_code: str
    billing_address: str
    status: str
    created_at: datetime


class InvoiceItemCreate(StrictModel):
    description: str = Field(min_length=2, max_length=300)
    hsn_sac_code: str = Field(default="998314", pattern=r"^[0-9]{4,8}$")
    quantity: Decimal = Field(gt=0, le=100000)
    unit_price: Decimal = Field(ge=0, le=100000000)
    gst_rate: Decimal = Field(ge=0, le=28)


class InvoiceCreateRequest(StrictModel):
    customer_id: uuid.UUID
    invoice_number: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9\-_/]+$")
    issue_date: date
    due_date: date
    supply_type: str = Field(default="intra_state", pattern=r"^(intra_state|inter_state)$")
    status: str = Field(default="issued", pattern=r"^(draft|issued|paid|overdue)$")
    notes: Optional[str] = Field(default=None, max_length=1000)
    items: List[InvoiceItemCreate] = Field(min_length=1, max_length=50)


class InvoiceUpdateRequest(StrictModel):
    due_date: Optional[date] = None
    status: Optional[str] = Field(default=None, pattern=r"^(draft|issued|paid|overdue|cancelled)$")
    notes: Optional[str] = Field(default=None, max_length=1000)
    items: Optional[List[InvoiceItemCreate]] = Field(default=None, min_length=1, max_length=50)


class InvoiceItemResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    line_order: int
    description: str
    hsn_sac_code: str
    quantity: Decimal
    unit_price: Decimal
    gst_rate: Decimal
    line_total: Decimal


class InvoiceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: uuid.UUID
    customer_id: uuid.UUID
    customer_name: Optional[str] = None
    created_by_user_id: uuid.UUID
    invoice_number: str
    issue_date: date
    due_date: date
    status: str
    supply_type: str
    subtotal: Decimal
    cgst_amount: Decimal
    sgst_amount: Decimal
    igst_amount: Decimal
    total_amount: Decimal
    notes: Optional[str] = None
    attachment_filename: Optional[str] = None
    items: List[InvoiceItemResponse] = []
    created_at: datetime


class PaginatedInvoicesResponse(BaseModel):
    items: List[InvoiceResponse]
    total: int
    page: int
    page_size: int


class PaginatedCustomersResponse(BaseModel):
    items: List[CustomerResponse]
    total: int
    page: int
    page_size: int


class GSTSlabSummary(BaseModel):
    gst_rate: Decimal
    taxable_value: Decimal
    cgst: Decimal
    sgst: Decimal
    igst: Decimal
    invoice_count: int


class GSTReportResponse(BaseModel):
    tenant_id: uuid.UUID
    period_label: str
    total_invoices: int
    total_taxable_value: Decimal
    total_cgst: Decimal
    total_sgst: Decimal
    total_igst: Decimal
    total_tax: Decimal
    total_invoice_value: Decimal
    slabs: List[GSTSlabSummary]
    simulation_notice: str
