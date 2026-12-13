import React, { useState } from "react";
import { Building2, KeyRound } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import { Card, ErrorAlert, PageHeader } from "../components/UiPrimitives";
import { OrganizationSummary } from "../types";

export const OnboardingPage: React.FC = () => {
  const { user, refreshUser, switchTenant } = useAuth();
  const [name, setName] = useState("");
  const [gstin, setGstin] = useState("");
  const [industry, setIndustry] = useState("Financial Services");
  const [inviteToken, setInviteToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    try {
      const org = await apiRequest<OrganizationSummary>("/organizations", {
        method: "POST",
        body: JSON.stringify({
          name,
          gstin: gstin.trim() || undefined,
          industry,
        }),
      });
      await refreshUser();
      setName("");
      setGstin("");
      setSuccess(`Organization '${org.name}' created and set as active tenant.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create organization");
    }
  };

  const handleAcceptInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    try {
      const org = await apiRequest<OrganizationSummary>("/organizations/invitations/accept", {
        method: "POST",
        body: JSON.stringify({ token: inviteToken }),
      });
      await refreshUser();
      setInviteToken("");
      setSuccess(`Joined '${org.name}' via controlled invitation.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid invitation token");
    }
  };

  return (
    <div>
      <PageHeader
        title="Organization Onboarding & Multi-Tenancy"
        subtitle="Create an isolated financial tenant workspace or join an organization via a cryptographic invitation token."
      />
      <ErrorAlert message={error} />
      {success && (
        <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800 text-sm text-emerald-700 dark:text-emerald-300 mb-4">
          {success}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        <Card className="p-6">
          <div className="flex items-center gap-2 font-semibold mb-4">
            <Building2 className="w-5 h-5 text-indigo-600" />
            Create New Organization Tenant
          </div>
          <form onSubmit={handleCreateOrg} className="space-y-3">
            <div>
              <label className="block text-xs font-medium mb-1">Organization Legal Name</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Apex FinTech Advisors Pvt Ltd"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">GSTIN (Optional 15-char, encrypted at rest)</label>
              <input
                type="text"
                value={gstin}
                onChange={(e) => setGstin(e.target.value.toUpperCase())}
                placeholder="27AABCA1234F1Z5"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Industry</label>
              <input
                type="text"
                value={industry}
                onChange={(e) => setIndustry(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium"
            >
              Create Organization
            </button>
          </form>
        </Card>

        <Card className="p-6">
          <div className="flex items-center gap-2 font-semibold mb-4">
            <KeyRound className="w-5 h-5 text-indigo-600" />
            Join via Controlled Invitation
          </div>
          <form onSubmit={handleAcceptInvite} className="space-y-3">
            <div>
              <label className="block text-xs font-medium mb-1">Invitation Token</label>
              <input
                type="text"
                required
                value={inviteToken}
                onChange={(e) => setInviteToken(e.target.value)}
                placeholder="Paste invitation token generated by org_admin"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-slate-900 dark:bg-indigo-600 hover:opacity-90 text-white text-sm font-medium"
            >
              Accept Invitation
            </button>
          </form>
        </Card>
      </div>

      <Card className="p-6">
        <h2 className="font-semibold mb-3">Your Authorized Organizations</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {user?.organizations.map((org) => (
            <div
              key={org.id}
              className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 flex items-center justify-between"
            >
              <div>
                <div className="font-semibold text-sm">{org.name}</div>
                <div className="text-xs text-slate-500">
                  Role: {org.role_name} • GSTIN: {org.gstin_masked || "Not set"}
                </div>
              </div>
              {user.active_tenant_id === org.id ? (
                <span className="text-xs px-2.5 py-1 rounded-full bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300 font-medium">
                  Active
                </span>
              ) : (
                <button
                  onClick={() => void switchTenant(org.id)}
                  className="text-xs px-3 py-1 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Switch
                </button>
              )}
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
};
