import React, { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  Building2,
  ClipboardList,
  FileCheck2,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Users,
  X,
} from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { useTheme } from "../hooks/useTheme";

export const AppLayout: React.FC = () => {
  const { user, logout, switchTenant, hasPermission } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const navItems = [
    { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard, show: true },
    { to: "/invoices", label: "Invoices", icon: FileText, show: hasPermission("invoices:read") },
    { to: "/customers", label: "Customers", icon: Building2, show: hasPermission("customers:read") },
    { to: "/gst-reports", label: "GST Reports", icon: FileCheck2, show: hasPermission("reports:read") },
    { to: "/users-roles", label: "Users & RBAC", icon: Users, show: hasPermission("users:read") },
    { to: "/security-centre", label: "Security Centre", icon: Shield, show: hasPermission("security:read") },
    { to: "/soc", label: "SOC Monitoring", icon: Activity, show: hasPermission("security:read") },
    { to: "/audit-logs", label: "Audit Logs", icon: ClipboardList, show: hasPermission("security:read") },
    {
      to: "/vulnerability-report",
      label: "Vuln & Compliance",
      icon: ShieldAlert,
      show: hasPermission("security:read") || hasPermission("compliance:read"),
    },
    { to: "/onboarding", label: "Organizations", icon: Building2, show: true },
    { to: "/settings", label: "Settings & MFA", icon: Settings, show: true },
  ].filter((item) => item.show);

  const handleLogout = async () => {
    await logout();
    navigate("/login");
  };

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950">
      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 bg-slate-900 text-slate-100 flex flex-col transition-transform duration-200 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        }`}
      >
        <div className="h-16 flex items-center justify-between px-5 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-indigo-600 flex items-center justify-center">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <span className="font-bold tracking-tight text-white">ClearShield</span>
              <span className="block text-[10px] uppercase tracking-wider text-indigo-300">
                FinTech Security
              </span>
            </div>
          </div>
          <button className="lg:hidden text-slate-400" onClick={() => setSidebarOpen(false)}>
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Tenant switcher */}
        {user && user.organizations.length > 0 && (
          <div className="px-4 py-3 border-b border-slate-800">
            <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1">
              Active Tenant
            </label>
            <select
              value={user.active_tenant_id || ""}
              onChange={(e) => void switchTenant(e.target.value)}
              className="w-full bg-slate-800 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            >
              {user.organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name}
                </option>
              ))}
            </select>
            {user.active_role && (
              <div className="mt-1.5 text-[11px] text-indigo-300">
                Role: <span className="font-semibold">{user.active_role}</span>
              </div>
            )}
          </div>
        )}

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                    isActive
                      ? "bg-indigo-600 text-white"
                      : "text-slate-300 hover:bg-slate-800 hover:text-white"
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 space-y-3">
          {user && (
            <div className="text-xs">
              <div className="font-medium text-white truncate">{user.full_name}</div>
              <div className="text-slate-400 truncate">{user.email}</div>
            </div>
          )}
          <div className="flex items-center justify-between gap-2">
            <button
              onClick={toggleTheme}
              className="flex-1 flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
            >
              {theme === "dark" ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              {theme === "dark" ? "Light" : "Dark"}
            </button>
            <button
              onClick={() => void handleLogout()}
              className="flex-1 flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-rose-600/20 hover:bg-rose-600/30 text-xs text-rose-300"
            >
              <LogOut className="w-3.5 h-3.5" />
              Logout
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between px-4 lg:px-8">
          <button
            className="lg:hidden p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            onClick={() => setSidebarOpen(true)}
          >
            <Menu className="w-5 h-5" />
          </button>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Local Simulation Environment • Synthetic Financial Data Only • Zero External Cloud Dependencies
          </div>
          <div className="flex items-center gap-2 text-xs">
            <span
              className={`px-2 py-0.5 rounded-full font-medium ${
                user?.mfa_enabled
                  ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300"
                  : "bg-amber-100 text-amber-700 dark:bg-amber-950/60 dark:text-amber-300"
              }`}
            >
              {user?.mfa_enabled ? "MFA Protected" : "MFA Optional"}
            </span>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8 max-w-7xl w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
