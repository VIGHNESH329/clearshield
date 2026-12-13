import React, { useState } from "react";
import { KeyRound, ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { useTheme } from "../hooks/useTheme";
import { apiRequest } from "../services/api";
import { Card, ErrorAlert, PageHeader } from "../components/UiPrimitives";

export const SettingsPage: React.FC = () => {
  const { user, refreshUser } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [setupData, setSetupData] = useState<{
    secret: string;
    provisioning_uri: string;
    recovery_codes: string[];
  } | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const handleStartMfa = async () => {
    setError(null);
    setSuccess(null);
    try {
      const res = await apiRequest<{
        secret: string;
        provisioning_uri: string;
        recovery_codes: string[];
      }>("/auth/mfa/setup", { method: "POST" });
      setSetupData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to initialize MFA");
    }
  };

  const handleConfirmMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiRequest("/auth/mfa/verify", {
        method: "POST",
        body: JSON.stringify({ code: totpCode }),
      });
      setSetupData(null);
      setTotpCode("");
      await refreshUser();
      setSuccess("TOTP MFA enabled and session rotated securely.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid TOTP code");
    }
  };

  return (
    <div>
      <PageHeader
        title="Security Settings & TOTP MFA"
        subtitle="Manage authenticator-based multi-factor authentication, recovery codes, and interface preferences."
      />
      <ErrorAlert message={error} />
      {success && (
        <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 text-sm text-emerald-700 dark:text-emerald-300 mb-4">
          {success}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card className="p-6">
          <div className="flex items-center gap-2 font-semibold text-sm mb-3">
            <KeyRound className="w-4 h-4 text-indigo-600" />
            Multi-Factor Authentication (TOTP)
          </div>
          <p className="text-xs text-slate-500 mb-4">
            Status:{" "}
            <strong className={user?.mfa_enabled ? "text-emerald-600" : "text-amber-600"}>
              {user?.mfa_enabled ? "Enabled (Protected)" : "Not Enabled"}
            </strong>
          </p>

          <button
            onClick={() => void handleStartMfa()}
            className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-medium"
          >
            {user?.mfa_enabled ? "Rotate TOTP Secret" : "Enable TOTP MFA"}
          </button>

          {setupData && (
            <div className="mt-5 p-4 rounded-lg bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 space-y-3 text-xs">
              <div>
                <strong>Secret Key (Base32):</strong>{" "}
                <code className="font-mono bg-white dark:bg-slate-900 px-2 py-0.5 rounded">
                  {setupData.secret}
                </code>
              </div>
              <div className="break-all text-[11px] text-slate-500">
                <strong>Provisioning URI:</strong> {setupData.provisioning_uri}
              </div>
              <div>
                <strong>Single-Use Recovery Codes (save securely):</strong>
                <div className="grid grid-cols-2 gap-1.5 mt-1 font-mono">
                  {setupData.recovery_codes.map((c) => (
                    <span key={c} className="px-2 py-1 rounded bg-white dark:bg-slate-900">
                      {c}
                    </span>
                  ))}
                </div>
              </div>
              <form onSubmit={handleConfirmMfa} className="flex gap-2 pt-2">
                <input
                  type="text"
                  required
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="Enter 6-digit TOTP"
                  className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5"
                />
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 text-white font-medium"
                >
                  Verify & Activate
                </button>
              </form>
            </div>
          )}
        </Card>

        <Card className="p-6 space-y-4">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <ShieldCheck className="w-4 h-4 text-indigo-600" />
            Session & Display Preferences
          </div>
          <div className="text-xs text-slate-500 space-y-1">
            <div>Account Email: <strong>{user?.email}</strong></div>
            <div>Active Role: <strong>{user?.active_role || "None"}</strong></div>
            <div>Session Storage: <strong>Server-side PostgreSQL + HttpOnly Cookie + CSRF Token</strong></div>
          </div>
          <button
            onClick={toggleTheme}
            className="px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium"
          >
            Switch to {theme === "dark" ? "Light" : "Dark"} Theme
          </button>
        </Card>
      </div>
    </div>
  );
};
