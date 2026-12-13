import React, { useEffect, useState } from "react";
import { apiRequest } from "../services/api";
import { Card, ErrorAlert, LoadingBlock, PageHeader, SeverityBadge } from "../components/UiPrimitives";
import { AuditLog } from "../types";

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [filter, setFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = async (actionFilter?: string) => {
    setLoading(true);
    try {
      const q = actionFilter ? `?action=${encodeURIComponent(actionFilter)}` : "";
      const res = await apiRequest<AuditLog[]>(`/security/audit-logs${q}`);
      setLogs(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit logs");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadLogs();
  }, []);

  return (
    <div>
      <PageHeader
        title="Audit Log Viewer"
        subtitle="Tamper-evident UTC audit trail of authentication, financial mutations, and administrative actions."
        actions={
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void loadLogs(filter);
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter action (e.g. invoice)"
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-1.5 text-xs"
            />
            <button
              type="submit"
              className="px-3 py-1.5 rounded-lg bg-indigo-600 text-white text-xs font-medium"
            >
              Filter
            </button>
          </form>
        }
      />

      <ErrorAlert message={error} />

      {loading ? (
        <LoadingBlock />
      ) : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/60 text-left">
                <tr>
                  <th className="p-3">Timestamp (UTC)</th>
                  <th className="p-3">Action</th>
                  <th className="p-3">Resource</th>
                  <th className="p-3">Outcome</th>
                  <th className="p-3">IP Address</th>
                  <th className="p-3">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {logs.map((log) => (
                  <tr key={log.id}>
                    <td className="p-3 font-mono whitespace-nowrap">
                      {new Date(log.created_at).toISOString().replace("T", " ").slice(0, 19)}
                    </td>
                    <td className="p-3 font-mono font-semibold">{log.action}</td>
                    <td className="p-3">
                      {log.resource_type} {log.resource_id ? `(${log.resource_id.slice(0, 8)}...)` : ""}
                    </td>
                    <td className="p-3">
                      <SeverityBadge value={log.outcome === "success" ? "passed" : "high"} />
                    </td>
                    <td className="p-3 font-mono">{log.ip_address || "—"}</td>
                    <td className="p-3 font-mono text-[11px] text-slate-500">
                      {JSON.stringify(log.details)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
};
