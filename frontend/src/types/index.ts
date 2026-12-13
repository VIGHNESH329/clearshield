export interface OrganizationSummary {
  id: string;
  name: string;
  slug: string;
  gstin_masked: string | null;
  industry: string;
  country: string;
  role_name: string | null;
  created_at: string;
}

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  is_platform_admin: boolean;
  mfa_enabled: boolean;
  mfa_verified: boolean;
  active_tenant_id: string | null;
  active_role: string | null;
  permissions: string[];
  organizations: OrganizationSummary[];
  csrf_token: string | null;
}

export interface AuthResponse {
  status: string;
  mfa_required: boolean;
  user: UserProfile;
}

export interface Customer {
  id: string;
  tenant_id: string;
  name: string;
  email: string;
  phone: string | null;
  gstin_masked: string | null;
  state_code: string;
  billing_address: string;
  status: string;
  created_at: string;
}

export interface InvoiceItem {
  id?: string;
  line_order?: number;
  description: string;
  hsn_sac_code: string;
  quantity: number | string;
  unit_price: number | string;
  gst_rate: number | string;
  line_total?: number | string;
}

export interface Invoice {
  id: string;
  tenant_id: string;
  customer_id: string;
  customer_name: string | null;
  created_by_user_id: string;
  invoice_number: string;
  issue_date: string;
  due_date: string;
  status: string;
  supply_type: string;
  subtotal: string;
  cgst_amount: string;
  sgst_amount: string;
  igst_amount: string;
  total_amount: string;
  notes: string | null;
  attachment_filename: string | null;
  items: InvoiceItem[];
  created_at: string;
}

export interface GSTSlabSummary {
  gst_rate: string;
  taxable_value: string;
  cgst: string;
  sgst: string;
  igst: string;
  invoice_count: number;
}

export interface GSTReport {
  tenant_id: string;
  period_label: string;
  total_invoices: number;
  total_taxable_value: string;
  total_cgst: string;
  total_sgst: string;
  total_igst: string;
  total_tax: string;
  total_invoice_value: string;
  slabs: GSTSlabSummary[];
  simulation_notice: string;
}

export interface MemberSummary {
  user_id: string;
  email: string;
  full_name: string;
  role_name: string;
  status: string;
  mfa_enabled: boolean;
  last_login_at: string | null;
}

export interface RoleDefinition {
  id: string;
  name: string;
  description: string;
  permissions: string[];
}

export interface SecurityEvent {
  id: string;
  tenant_id: string | null;
  user_id: string | null;
  event_type: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  source_ip: string | null;
  endpoint: string | null;
  message: string;
  metadata_json: Record<string, unknown>;
  occurred_at: string;
}

export interface SecurityAlert {
  id: string;
  rule_name: string;
  title: string;
  description: string;
  severity: string;
  status: "open" | "acknowledged" | "resolved" | "false_positive";
  source_ip: string | null;
  evidence: Record<string, unknown>;
  created_at: string;
}

export interface SecurityIncident {
  id: string;
  alert_id: string | null;
  title: string;
  summary: string;
  severity: string;
  status: "open" | "investigating" | "contained" | "resolved";
  ir_phase: "Detection" | "Analysis" | "Containment" | "Eradication" | "Recovery" | "Lessons Learned";
  containment_notes: string | null;
  eradication_notes: string | null;
  recovery_notes: string | null;
  lessons_learned: string | null;
  created_at: string;
  updated_at: string;
}

export interface SecuritySummary {
  total_events: number;
  critical_alerts: number;
  high_alerts: number;
  open_alerts: number;
  open_incidents: number;
  events_by_severity: Record<string, number>;
  events_by_category: Record<string, number>;
  recent_events: SecurityEvent[];
}

export interface AuditLog {
  id: string;
  actor_user_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: string;
  ip_address: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface CloudPostureResponse {
  simulation_notice: string;
  summary: {
    total_checks: number;
    passed: number;
    open_findings: number;
    score_percent: number;
  };
  findings: Array<{
    check_id: string;
    category: string;
    title: string;
    severity: string;
    status: string;
    resource: string;
    remediation: string;
  }>;
  iam_roles: Array<{
    role_name: string;
    description: string;
    permission_count: number;
  }>;
  network_boundaries: Array<{
    zone: string;
    network: string;
    allowed_ingress: string;
    egress: string;
  }>;
}

export interface VulnerabilityItem {
  id: string;
  code: string;
  title: string;
  category: string;
  severity: string;
  status: string;
  attack_scenario: string;
  expected_behavior: string;
  actual_result: string;
  remediation: string;
}

export interface ComplianceControl {
  id: string;
  framework: string;
  control_id: string;
  title: string;
  domain: string;
  implementation_status: string;
  evidence_summary: string;
  owner_role: string;
}

export interface RiskItem {
  id: string;
  risk_code: string;
  title: string;
  asset: string;
  likelihood: number;
  impact: number;
  risk_rating: string;
  mitigation_plan: string;
  status: string;
}

export interface ThreatItem {
  id: string;
  stride_category: string;
  threat_description: string;
  affected_asset: string;
  attack_scenario: string;
  likelihood: string;
  impact: string;
  risk_rating: string;
  mitigation: string;
}
