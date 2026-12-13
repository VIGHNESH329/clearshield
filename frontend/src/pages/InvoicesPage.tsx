import React, { useEffect, useState } from "react";
import { Plus, Trash2, Upload } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import { Card, ErrorAlert, LoadingBlock, PageHeader, SeverityBadge, formatINR } from "../components/UiPrimitives";
import { Customer, Invoice } from "../types";

export const InvoicesPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [invoices, setInvoices] = useState<Invoice[]>([]);
  const [customers, setCustomers] = useState<Customer[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);

  // Create form state
  const [customerId, setCustomerId] = useState("");
  const [invoiceNumber, setInvoiceNumber] = useState("");
  const [issueDate, setIssueDate] = useState(new Date().toISOString().slice(0, 10));
  const [dueDate, setDueDate] = useState(new Date().toISOString().slice(0, 10));
  const [supplyType, setSupplyType] = useState("intra_state");
  const [description, setDescription] = useState("Cloud Tax Reconciliation Service");
  const [unitPrice, setUnitPrice] = useState("25000");
  const [gstRate, setGstRate] = useState("18");

  const loadData = async () => {
    setLoading(true);
    try {
      const [invRes, custRes] = await Promise.all([
        apiRequest<{ items: Invoice[] }>("/invoices?page=1&page_size=50"),
        apiRequest<{ items: Customer[] }>("/customers?page=1&page_size=50"),
      ]);
      setInvoices(invRes.items);
      setCustomers(custRes.items);
      if (custRes.items.length > 0 && !customerId) {
        setCustomerId(custRes.items[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load invoices");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiRequest<Invoice>("/invoices", {
        method: "POST",
        body: JSON.stringify({
          customer_id: customerId,
          invoice_number: invoiceNumber,
          issue_date: issueDate,
          due_date: dueDate,
          supply_type: supplyType,
          status: "issued",
          items: [
            {
              description,
              hsn_sac_code: "998314",
              quantity: "1",
              unit_price: unitPrice,
              gst_rate: gstRate,
            },
          ],
        }),
      });
      setInvoiceNumber("");
      setShowForm(false);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create invoice");
    }
  };

  const handleDelete = async (id: string) => {
    setError(null);
    try {
      await apiRequest(`/invoices/${id}`, { method: "DELETE" });
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    }
  };

  const handleUpload = async (invoiceId: string, file: File) => {
    setError(null);
    const formData = new FormData();
    formData.append("file", file);
    try {
      await apiRequest(`/invoices/${invoiceId}/attachment`, {
        method: "POST",
        body: formData,
      });
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Attachment upload rejected");
    }
  };

  return (
    <div>
      <PageHeader
        title="Invoice Management"
        subtitle="Tenant-isolated GST invoice ledger with server-side tax computation and magic-byte verified attachments."
        actions={
          hasPermission("invoices:write") && (
            <button
              onClick={() => setShowForm((s) => !s)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium"
            >
              <Plus className="w-4 h-4" />
              New Invoice
            </button>
          )
        }
      />

      <ErrorAlert message={error} />

      {showForm && (
        <Card className="p-6 mb-6">
          <h2 className="font-semibold text-sm mb-4">Create GST Tax Invoice</h2>
          <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium mb-1">Customer</label>
              <select
                value={customerId}
                onChange={(e) => setCustomerId(e.target.value)}
                required
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              >
                {customers.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Invoice Number</label>
              <input
                type="text"
                required
                value={invoiceNumber}
                onChange={(e) => setInvoiceNumber(e.target.value)}
                placeholder="INV-2026-010"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Supply Type</label>
              <select
                value={supplyType}
                onChange={(e) => setSupplyType(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              >
                <option value="intra_state">Intra-State (CGST + SGST)</option>
                <option value="inter_state">Inter-State (IGST)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Issue Date</label>
              <input
                type="date"
                value={issueDate}
                onChange={(e) => setIssueDate(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Due Date</label>
              <input
                type="date"
                value={dueDate}
                onChange={(e) => setDueDate(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Line Description</label>
              <input
                type="text"
                required
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Unit Price (INR)</label>
              <input
                type="number"
                required
                min="1"
                value={unitPrice}
                onChange={(e) => setUnitPrice(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">GST Rate (%)</label>
              <select
                value={gstRate}
                onChange={(e) => setGstRate(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              >
                <option value="5">5%</option>
                <option value="12">12%</option>
                <option value="18">18%</option>
                <option value="28">28%</option>
              </select>
            </div>
            <div className="flex items-end">
              <button
                type="submit"
                className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium"
              >
                Save Invoice
              </button>
            </div>
          </form>
        </Card>
      )}

      {loading ? (
        <LoadingBlock />
      ) : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/60 text-slate-600 dark:text-slate-300">
                <tr className="text-left">
                  <th className="p-3">Invoice #</th>
                  <th className="p-3">Customer</th>
                  <th className="p-3">Issue Date</th>
                  <th className="p-3">Supply</th>
                  <th className="p-3">Subtotal</th>
                  <th className="p-3">GST</th>
                  <th className="p-3">Total</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Attachment</th>
                  <th className="p-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {invoices.map((inv) => {
                  const tax =
                    parseFloat(inv.cgst_amount) +
                    parseFloat(inv.sgst_amount) +
                    parseFloat(inv.igst_amount);
                  return (
                    <tr key={inv.id}>
                      <td className="p-3 font-semibold">{inv.invoice_number}</td>
                      <td className="p-3">{inv.customer_name}</td>
                      <td className="p-3">{inv.issue_date}</td>
                      <td className="p-3">{inv.supply_type}</td>
                      <td className="p-3">{formatINR(inv.subtotal)}</td>
                      <td className="p-3">{formatINR(tax)}</td>
                      <td className="p-3 font-semibold">{formatINR(inv.total_amount)}</td>
                      <td className="p-3">
                        <SeverityBadge value={inv.status} />
                      </td>
                      <td className="p-3">
                        {inv.attachment_filename ? (
                          <span className="text-emerald-600 dark:text-emerald-400">Attached</span>
                        ) : (
                          hasPermission("invoices:write") && (
                            <label className="inline-flex items-center gap-1 cursor-pointer text-indigo-600 hover:underline">
                              <Upload className="w-3.5 h-3.5" />
                              <span>PDF/IMG</span>
                              <input
                                type="file"
                                accept=".pdf,.png,.jpg,.jpeg"
                                className="hidden"
                                onChange={(e) => {
                                  const f = e.target.files?.[0];
                                  if (f) void handleUpload(inv.id, f);
                                }}
                              />
                            </label>
                          )
                        )}
                      </td>
                      <td className="p-3 text-right">
                        {hasPermission("invoices:delete") && (
                          <button
                            onClick={() => void handleDelete(inv.id)}
                            className="p-1.5 rounded hover:bg-rose-50 dark:hover:bg-rose-950/40 text-rose-600"
                            title="Delete invoice"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
};
