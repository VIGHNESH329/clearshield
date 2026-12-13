import React, { useEffect, useState } from "react";
import { Cloud, Network, RefreshCw, ShieldCheck } from "lucide-react";
import { apiRequest } from "../services/api";
import { Card, ErrorAlert, LoadingBlock, PageHeader, SeverityBadge } from "../components/UiPrimitives";
import { CloudPostureResponse } from "../types";

export const SecurityCentrePage: React.FC = () => {
  const [posture, setPosture] = useState<CloudPostureResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadPosture = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<CloudPostureResponse>("/security/cloud-posture");
      setPosture(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run posture checks");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadPosture();
  }, []);

  if (loading) return <LoadingBlock label="Evaluating local simulated cloud security posture..." />;

  return (
    <div>
      <PageHeader
        title="Security Centre & Local Cloud Posture Simulation"
        subtitle="Actionable IAM, encryption, storage, and network boundary checks inspired by cloud CSPM."
        actions={
          <button
            onClick={() => void loadPosture()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium"
          >
            <RefreshCw className="w-4 h-4" />
            Re-run Checks
          </button>
        }
      />
      <ErrorAlert message={error} />

      {posture && (
        <>
          <div className="p-3 rounded-lg bg-sky-50 dark:bg-sky-950/40 border border-sky-200 dark:border-sky-800 text-xs text-sky-800 dark:text-sky-300 mb-6 flex items-center gap-2">
            <Cloud className="w-4 h-4 shrink-0" />
            <span>{posture.simulation_notice}</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 mb-6">
            <Card className="p-4">
              <div className="text-xs text-slate-500">Posture Score</div>
              <div className="text-2xl font-bold text-indigo-600 mt-1">
                {posture.summary.score_percent}%
              </div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-500">Total Checks</div>
              <div className="text-2xl font-bold mt-1">{posture.summary.total_checks}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-500">Passed Controls</div>
              <div className="text-2xl font-bold text-emerald-600 mt-1">{posture.summary.passed}</div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-slate-500">Open Recommendations</div>
              <div className="text-2xl font-bold text-amber-600 mt-1">{posture.summary.open_findings}</div>
            </Card>
          </div>

          <Card className="overflow-hidden mb-6">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 font-semibold text-sm flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-indigo-600" />
              Simulated Cloud Security Posture Findings
            </div>
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {posture.findings.map((f) => (
                <div key={f.check_id} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-slate-500">{f.check_id}</span>
                      <span className="font-semibold text-sm">{f.title}</span>
                    </div>
                    <div className="text-xs text-slate-500 mt-1">
                      Category: {f.category} • Resource: <code className="font-mono">{f.resource}</code>
                    </div>
                    <div className="text-xs text-slate-700 dark:text-slate-300 mt-1">
                      <span className="font-medium">Remediation:</span> {f.remediation}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <SeverityBadge value={f.severity} />
                    <SeverityBadge value={f.status} />
                  </div>
                </div>
              ))}
            </div>
          </Card>

          <Card className="overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 font-semibold text-sm flex items-center gap-2">
              <Network className="w-4 h-4 text-indigo-600" />
              Local Network Segmentation & Firewall Policy Boundaries
            </div>
            <table className="w-full text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/60 text-left">
                <tr>
                  <th className="p-3">Security Zone</th>
                  <th className="p-3">Docker / Local Network</th>
                  <th className="p-3">Allowed Ingress</th>
                  <th className="p-3">Egress Policy</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {posture.network_boundaries.map((nb) => (
                  <tr key={nb.zone}>
                    <td className="p-3 font-semibold">{nb.zone}</td>
                    <td className="p-3 font-mono">{nb.network}</td>
                    <td className="p-3">{nb.allowed_ingress}</td>
                    <td className="p-3">{nb.egress}</td>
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
