import React, { useEffect, useState } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer } from "recharts";
import { AlertTriangle, Building2, FileText, IndianRupee, ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import { Card, ErrorAlert, LoadingBlock, PageHeader, SeverityBadge, formatINR } from "../components/UiPrimitives";
import { GSTReport, Invoice, SecuritySummary } from "../types";

export const DashboardPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [invoices, setInvoices] = useState<Invoice[]>([]);
  const [gstReport, setGstReport] = useState<GSTReport | null>(null);
  const [secSummary, setSecSummary] = useState<SecuritySummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      try {
        const [invRes, gstRes] = await Promise.all([
          apiRequest<{ items: Invoice[] }>("/invoices?page=1&page_size=10"),
          apiRequest<GSTReport>("/invoices/gst-report"),
        ]);
        setInvoices(invRes.items);
        setGstReport(gstRes);

        if (hasPermission("security:read")) {
          const secRes = await apiRequest<SecuritySummary>("/security/summary");
          setSecSummary(secRes);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load dashboard");
      } finally {
        setLoading(false);
      }
    };
    void load();
  }, [hasPermission]);

  if (loading) return <LoadingBlock label="Loading executive financial & security dashboard..." />;

  const slabData =
    gstReport?.slabs.map((s) => ({
      slab: `${s.gst_rate}% GST`,
      taxable: parseFloat(s.taxable_value),
      tax: parseFloat(s.cgst) + parseFloat(s.sgst) + parseFloat(s.igst),
    })) || [];

  return (
    <div>
      <PageHeader
        title="Executive Financial & Security Overview"
        subtitle="Multi-tenant GST invoicing telemetry combined with real-time application security posture."
      />
      <ErrorAlert message={error} />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <Card className="p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium">
            <span>Total Invoice Value</span>
            <IndianRupee className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="text-2xl font-bold mt-2">
            {gstReport ? formatINR(gstReport.total_invoice_value) : "₹0.00"}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            Taxable: {gstReport ? formatINR(gstReport.total_taxable_value) : "₹0.00"}
          </div>
        </Card>

        <Card className="p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium">
            <span>Simulated GST Liability</span>
            <Building2 className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="text-2xl font-bold mt-2">
            {gstReport ? formatINR(gstReport.total_tax) : "₹0.00"}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {gstReport?.total_invoices || 0} active tax invoices
          </div>
        </Card>

        <Card className="p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium">
            <span>Security Events Tracked</span>
            <ShieldCheck className="w-4 h-4 text-sky-600" />
          </div>
          <div className="text-2xl font-bold mt-2">
            {secSummary ? secSummary.total_events : "Restricted"}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {secSummary ? "Live centralized JSONL + DB" : "Requires security:read role"}
          </div>
        </Card>

        <Card className="p-5">
          <div className="flex items-center justify-between text-slate-500 text-xs font-medium">
            <span>Open High/Critical Alerts</span>
            <AlertTriangle className="w-4 h-4 text-rose-600" />
          </div>
          <div className="text-2xl font-bold mt-2">
            {secSummary ? secSummary.critical_alerts + secSummary.high_alerts : "—"}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {secSummary ? `${secSummary.open_incidents} active incidents` : "SOC Analyst visibility"}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card className="p-6">
          <h2 className="font-semibold text-sm mb-4">GST Breakdown by Tax Slab (INR)</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={slabData}>
                <XAxis dataKey="slab" fontSize={12} />
                <YAxis fontSize={12} />
                <Tooltip />
                <Bar dataKey="taxable" name="Taxable Value" fill="#4f46e5" radius={[4, 4, 0, 0]} />
                <Bar dataKey="tax" name="GST Tax" fill="#10b981" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card className="p-6">
          <div className="flex items-center gap-2 font-semibold text-sm mb-4">
            <FileText className="w-4 h-4 text-indigo-600" />
            Recent Tenant Invoices
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="pb-2">Invoice #</th>
                  <th className="pb-2">Customer</th>
                  <th className="pb-2">Status</th>
                  <th className="pb-2 text-right">Total</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {invoices.map((inv) => (
                  <tr key={inv.id}>
                    <td className="py-2.5 font-medium">{inv.invoice_number}</td>
                    <td className="py-2.5 text-slate-600 dark:text-slate-300">{inv.customer_name}</td>
                    <td className="py-2.5">
                      <SeverityBadge value={inv.status} />
                    </td>
                    <td className="py-2.5 text-right font-semibold">{formatINR(inv.total_amount)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>
    </div>
  );
};
