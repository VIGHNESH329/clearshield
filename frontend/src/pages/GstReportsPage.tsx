import React, { useEffect, useState } from "react";
import { apiRequest } from "../services/api";
import { Card, ErrorAlert, LoadingBlock, PageHeader, formatINR } from "../components/UiPrimitives";
import { GSTReport } from "../types";

export const GstReportsPage: React.FC = () => {
  const [report, setReport] = useState<GSTReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const load = async () => {
      try {
        const res = await apiRequest<GSTReport>("/invoices/gst-report");
        setReport(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load GST report");
      } finally {
        setLoading(false);
      }
    };
    void load();
  }, []);

  if (loading) return <LoadingBlock />;

  return (
    <div>
      <PageHeader
        title="Simulated GST Compliance Reports"
        subtitle="GSTR-1 style outward tax summary computed server-side from active tenant invoices."
      />
      <ErrorAlert message={error} />

      {report && (
        <>
          <div className="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800 text-xs text-amber-800 dark:text-amber-300 mb-6">
            {report.simulation_notice}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 mb-6">
            <Card className="p-4">
              <div className="text-xs text-slate-500">Taxable Value</div>
              <div className="text-xl font-bold mt-1">{formatINR(report.total_taxable_value)}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-500">CGST</div>
              <div className="text-xl font-bold mt-1">{formatINR(report.total_cgst)}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-500">SGST</div>
              <div className="text-xl font-bold mt-1">{formatINR(report.total_sgst)}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-500">IGST</div>
              <div className="text-xl font-bold mt-1">{formatINR(report.total_igst)}</div>
            </Card>
          </div>

          <Card className="overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 font-semibold text-sm">
              Tax Slab Summary
            </div>
            <table className="w-full text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/60 text-left text-slate-600 dark:text-slate-300">
                <tr>
                  <th className="p-3">GST Slab</th>
                  <th className="p-3">Invoices</th>
                  <th className="p-3">Taxable Value</th>
                  <th className="p-3">CGST</th>
                  <th className="p-3">SGST</th>
                  <th className="p-3">IGST</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {report.slabs.map((slab) => (
                  <tr key={slab.gst_rate}>
                    <td className="p-3 font-semibold">{slab.gst_rate}%</td>
                    <td className="p-3">{slab.invoice_count}</td>
                    <td className="p-3">{formatINR(slab.taxable_value)}</td>
                    <td className="p-3">{formatINR(slab.cgst)}</td>
                    <td className="p-3">{formatINR(slab.sgst)}</td>
                    <td className="p-3">{formatINR(slab.igst)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </>
      )}
    </div>
  );
};
