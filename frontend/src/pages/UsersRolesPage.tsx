import React, { useEffect, useState } from "react";
import { UserPlus } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { apiRequest } from "../services/api";
import { Card, ErrorAlert, LoadingBlock, PageHeader, SeverityBadge } from "../components/UiPrimitives";
import { MemberSummary, RoleDefinition } from "../types";

export const UsersRolesPage: React.FC = () => {
  const { user, hasPermission } = useAuth();
  const [members, setMembers] = useState<MemberSummary[]>([]);
  const [roles, setRoles] = useState<RoleDefinition[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("employee");
  const [issuedToken, setIssuedToken] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    try {
      const [mRes, rRes] = await Promise.all([
        apiRequest<MemberSummary[]>("/users/members"),
        apiRequest<RoleDefinition[]>("/users/roles"),
      ]);
      setMembers(mRes);
      setRoles(rRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load RBAC data");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleRoleChange = async (userId: string, roleName: string) => {
    setError(null);
    try {
      await apiRequest(`/users/members/${userId}/role`, {
        method: "PUT",
        body: JSON.stringify({ role_name: roleName }),
      });
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Role update rejected");
    }
  };

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setIssuedToken(null);
    try {
      const res = await apiRequest<{ invite_token: string }>("/organizations/invitations", {
        method: "POST",
        body: JSON.stringify({ email: inviteEmail, role_name: inviteRole }),
      });
      setIssuedToken(res.invite_token);
      setInviteEmail("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to issue invite");
    }
  };

  if (loading) return <LoadingBlock />;

  return (
    <div>
      <PageHeader
        title="User & Role-Based Access Control (RBAC)"
        subtitle="Least-privilege permission verification, controlled invitations, and self-escalation prevention."
      />
      <ErrorAlert message={error} />

      {hasPermission("users:manage") && (
        <Card className="p-6 mb-6">
          <div className="flex items-center gap-2 font-semibold text-sm mb-3">
            <UserPlus className="w-4 h-4 text-indigo-600" />
            Invite Member to Active Organization
          </div>
          <form onSubmit={handleInvite} className="flex flex-col sm:flex-row gap-3">
            <input
              type="email"
              required
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              placeholder="colleague@company.demo"
              className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
            />
            <select
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-2 text-sm"
            >
              <option value="employee">employee</option>
              <option value="finance_manager">finance_manager</option>
              <option value="security_analyst">security_analyst</option>
              <option value="org_admin">org_admin</option>
            </select>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium"
            >
              Generate Invite Token
            </button>
          </form>
          {issuedToken && (
            <div className="mt-3 p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 text-xs">
              One-time Invitation Token: <code className="font-mono font-bold">{issuedToken}</code>
            </div>
          )}
        </Card>
      )}

      <Card className="overflow-hidden mb-6">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 font-semibold text-sm">
          Organization Members
        </div>
        <table className="w-full text-xs">
          <thead className="bg-slate-50 dark:bg-slate-800/60 text-left text-slate-600 dark:text-slate-300">
            <tr>
              <th className="p-3">User</th>
              <th className="p-3">Email</th>
              <th className="p-3">MFA</th>
              <th className="p-3">Status</th>
              <th className="p-3">Role</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {members.map((m) => (
              <tr key={m.user_id}>
                <td className="p-3 font-semibold">{m.full_name}</td>
                <td className="p-3">{m.email}</td>
                <td className="p-3">
                  <SeverityBadge value={m.mfa_enabled ? "passed" : "medium"} />
                </td>
                <td className="p-3">
                  <SeverityBadge value={m.status} />
                </td>
                <td className="p-3">
                  {hasPermission("users:manage") && m.user_id !== user?.id ? (
                    <select
                      value={m.role_name}
                      onChange={(e) => void handleRoleChange(m.user_id, e.target.value)}
                      className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-2 py-1 text-xs"
                    >
                      <option value="org_admin">org_admin</option>
                      <option value="security_analyst">security_analyst</option>
                      <option value="finance_manager">finance_manager</option>
                      <option value="employee">employee</option>
                    </select>
                  ) : (
                    <span className="font-medium">{m.role_name}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {roles.map((r) => (
          <Card key={r.id} className="p-5">
            <div className="font-semibold text-sm">{r.name}</div>
            <div className="text-xs text-slate-500 mt-0.5 mb-3">{r.description}</div>
            <div className="flex flex-wrap gap-1.5">
              {r.permissions.map((p) => (
                <span
                  key={p}
                  className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[11px] font-mono"
                >
                  {p}
                </span>
              ))}
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
};
