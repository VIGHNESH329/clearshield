import React, { useEffect, useState } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer } from "recharts";
import { Activity, AlertOctagon, Play, RefreshCw } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import { Card, ErrorAlert, LoadingBlock, PageHeader, SeverityBadge } from "../components/UiPrimitives";
import { SecurityAlert, SecurityIncident, SecuritySummary } from "../types";

const IR_PHASES = [
  "Detection",
  "Analysis",
  "Containment",
  "Eradication",
  "Recovery",
  "Lessons Learned",
] as const;

export const SocDashboardPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [summary, setSummary] = useState<SecuritySummary | null>(null);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [incidents, setIncidents] = useState<SecurityIncident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadSoc = async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumRes, alRes, incRes] = await Promise.all([
        apiRequest<SecuritySummary>("/security/summary"),
        apiRequest<SecurityAlert[]>("/security/alerts"),
        apiRequest<SecurityIncident[]>("/security/incidents"),
      ]);
      setSummary(sumRes);
      setAlerts(alRes);
      setIncidents(incRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load SOC telemetry");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadSoc();
  }, []);

  const triggerSimulation = async (scenario: string) => {
    setError(null);
    try {
      await apiRequest(`/security/simulate-event?scenario=${scenario}`, { method: "POST" });
      await loadSoc();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed");
    }
  };

  const updateAlert = async (id: string, status: string) => {
    setError(null);
    try {
      await apiRequest(`/security/alerts/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      await loadSoc();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Alert update failed");
    }
  };

  const updateIncident = async (id: string, status: string, irPhase: string) => {
    setError(null);
    try {
      await apiRequest(`/security/incidents/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status, ir_phase: irPhase }),
      });
      await loadSoc();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Incident update failed");
    }
  };

  if (loading) return <LoadingBlock label="Loading live SOC telemetry..." />;

  const chartData = summary
    ? Object.entries(summary.events_by_category).map(([category, count]) => ({ category, count }))
    : [];

  return (
    <div>
      <PageHeader
        title="SOC Monitoring & Incident Response"
        subtitle="Real-time security event correlation, detection rules, and 6-phase NIST Incident Response workflow."
        actions={
          <div className="flex flex-wrap gap-2">
            {hasPermission("security:manage") && (
              <>
                <button
                  onClick={() => void triggerSimulation("brute_force")}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-xs font-medium"
                >
                  <Play className="w-3.5 h-3.5" />
                  Sim Brute Force
                </button>
                <button
                  onClick={() => void triggerSimulation("cross_tenant_probe")}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-medium"
                >
                  <Play className="w-3.5 h-3.5" />
                  Sim IDOR Probe
                </button>
              </>
            )}
            <button
              onClick={() => void loadSoc()}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
          </div>
        }
      />

      <ErrorAlert message={error} />

      {summary && (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 mb-6">
            <Card className="p-4">
              <div className="text-xs text-slate-500">Total Events</div>
              <div className="text-2xl font-bold mt-1">{summary.total_events}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-500">Critical Alerts</div>
              <div className="text-2xl font-bold text-rose-600 mt-1">{summary.critical_alerts}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-500">High Alerts</div>
              <div className="text-2xl font-bold text-orange-600 mt-1">{summary.high_alerts}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-500">Open Incidents</div>
              <div className="text-2xl font-bold text-indigo-600 mt-1">{summary.open_incidents}</div>
            </Card>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
            <Card className="p-6">
              <div className="flex items-center gap-2 font-semibold text-sm mb-4">
                <Activity className="w-4 h-4 text-indigo-600" />
                Live Event Distribution by Category
              </div>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <XAxis dataKey="category" fontSize={11} />
                    <YAxis allowDecimals={false} fontSize={11} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#6366f1" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card className="p-6">
              <div className="flex items-center gap-2 font-semibold text-sm mb-4">
                <AlertOctagon className="w-4 h-4 text-rose-600" />
                Active Detection Alerts
              </div>
              <div className="space-y-3 max-h-60 overflow-y-auto pr-1">
                {alerts.map((al) => (
                  <div key={al.id} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold">{al.title}</span>
                      <div className="flex items-center gap-1.5">
                        <SeverityBadge value={al.severity} />
                        <SeverityBadge value={al.status} />
                      </div>
                    </div>
                    <p className="text-slate-500 mt-1">{al.description}</p>
                    {hasPermission("security:manage") && al.status !== "resolved" && (
                      <div className="flex gap-2 mt-2">
                        <button
                          onClick={() => void updateAlert(al.id, "acknowledged")}
                          className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200"
                        >
                          Acknowledge
                        </button>
                        <button
                          onClick={() => void updateAlert(al.id, "resolved")}
                          className="px-2 py-0.5 rounded bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300"
                        >
                          Resolve
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </Card>
          </div>

          <Card className="p-6 mb-6">
            <h2 className="font-semibold text-sm mb-4">
              Incident Response Workflow (Detection → Analysis → Containment → Eradication → Recovery → Lessons Learned)
            </h2>
            <div className="space-y-4">
              {incidents.map((inc) => (
                <div key={inc.id} className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-sm">{inc.title}</div>
                      <div className="text-xs text-slate-500 mt-0.5">{inc.summary}</div>
                    </div>
                    <div className="flex items-center gap-2">
                      <SeverityBadge value={inc.severity} />
                      <SeverityBadge value={inc.status} />
                      <span className="px-2 py-0.5 rounded bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300 text-xs font-medium">
                        {inc.ir_phase}
                      </span>
                    </div>
                  </div>
                  {hasPermission("security:manage") && (
                    <div className="mt-3 flex flex-wrap gap-2 text-xs">
                      <select
                        value={inc.status}
                        onChange={(e) => void updateIncident(inc.id, e.target.value, inc.ir_phase)}
                        className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-2 py-1"
                      >
                        <option value="open">open</option>
                        <option value="investigating">investigating</option>
                        <option value="contained">contained</option>
                        <option value="resolved">resolved</option>
                      </select>
                      <select
                        value={inc.ir_phase}
                        onChange={(e) => void updateIncident(inc.id, inc.status, e.target.value)}
                        className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-2 py-1"
                      >
                        {IR_PHASES.map((phase) => (
                          <option key={phase} value={phase}>
                            {phase}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </Card>

          <Card className="overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 font-semibold text-sm">
              Recent Security Events
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-slate-50 dark:bg-slate-800/60 text-left">
                  <tr>
                    <th className="p-3">Time (UTC)</th>
                    <th className="p-3">Event Type</th>
                    <th className="p-3">Severity</th>
                    <th className="p-3">Source IP</th>
                    <th className="p-3">Message</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {summary.recent_events.map((ev) => (
                    <tr key={ev.id}>
                      <td className="p-3 font-mono whitespace-nowrap">
                        {new Date(ev.occurred_at).toISOString().replace("T", " ").slice(0, 19)}
                      </td>
                      <td className="p-3 font-mono">{ev.event_type}</td>
                      <td className="p-3">
                        <SeverityBadge value={ev.severity} />
                      </td>
                      <td className="p-3 font-mono">{ev.source_ip || "—"}</td>
                      <td className="p-3">{ev.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
    </div>
  );
};
