import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./hooks/useAuth";
import { ThemeProvider } from "./hooks/useTheme";
import { AppLayout } from "./layouts/AppLayout";
import { LoadingBlock } from "./components/UiPrimitives";
import { LoginPage } from "./pages/LoginPage";
import { RegisterPage } from "./pages/RegisterPage";
import { OnboardingPage } from "./pages/OnboardingPage";
import { DashboardPage } from "./pages/DashboardPage";
import { InvoicesPage } from "./pages/InvoicesPage";
import { CustomersPage } from "./pages/CustomersPage";
import { GstReportsPage } from "./pages/GstReportsPage";
import { UsersRolesPage } from "./pages/UsersRolesPage";
import { SecurityCentrePage } from "./pages/SecurityCentrePage";
import { SocDashboardPage } from "./pages/SocDashboardPage";
import { AuditLogsPage } from "./pages/AuditLogsPage";
import { VulnerabilityReportPage } from "./pages/VulnerabilityReportPage";
import { SettingsPage } from "./pages/SettingsPage";

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading, mfaRequired } = useAuth();
  if (loading) return <LoadingBlock label="Verifying server session..." />;
  if (!user || mfaRequired) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

export const App: React.FC = () => {
  return (
    <ThemeProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <AppLayout />
                </ProtectedRoute>
              }
            >
              <Route index element={<Navigate to="/dashboard" replace />} />
              <Route path="onboarding" element={<OnboardingPage />} />
              <Route path="dashboard" element={<DashboardPage />} />
              <Route path="invoices" element={<InvoicesPage />} />
              <Route path="customers" element={<CustomersPage />} />
              <Route path="gst-reports" element={<GstReportsPage />} />
              <Route path="users-roles" element={<UsersRolesPage />} />
              <Route path="security-centre" element={<SecurityCentrePage />} />
              <Route path="soc" element={<SocDashboardPage />} />
              <Route path="audit-logs" element={<AuditLogsPage />} />
              <Route path="vulnerability-report" element={<VulnerabilityReportPage />} />
              <Route path="settings" element={<SettingsPage />} />
            </Route>
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  );
};

export default App;
