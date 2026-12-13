import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { apiRequest } from "../services/api";
import { AuthResponse, UserProfile } from "../types";

interface AuthContextValue {
  user: UserProfile | null;
  loading: boolean;
  mfaRequired: boolean;
  refreshUser: () => Promise<void>;
  login: (email: string, password: string) => Promise<AuthResponse>;
  register: (payload: {
    email: string;
    full_name: string;
    password: string;
    organization_name?: string;
    invite_token?: string;
  }) => Promise<AuthResponse>;
  verifyMfa: (code: string) => Promise<AuthResponse>;
  logout: () => Promise<void>;
  switchTenant: (organizationId: string) => Promise<void>;
  hasPermission: (perm: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [mfaRequired, setMfaRequired] = useState(false);

  const refreshUser = useCallback(async () => {
    try {
      const profile = await apiRequest<UserProfile>("/auth/me");
      setUser(profile);
      setMfaRequired(profile.mfa_enabled && !profile.mfa_verified);
    } catch {
      setUser(null);
      setMfaRequired(false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  const login = async (email: string, password: string) => {
    const res = await apiRequest<AuthResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    setUser(res.user);
    setMfaRequired(res.mfa_required);
    return res;
  };

  const register = async (payload: {
    email: string;
    full_name: string;
    password: string;
    organization_name?: string;
    invite_token?: string;
  }) => {
    const res = await apiRequest<AuthResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    setUser(res.user);
    setMfaRequired(false);
    return res;
  };

  const verifyMfa = async (code: string) => {
    const res = await apiRequest<AuthResponse>("/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
    setUser(res.user);
    setMfaRequired(false);
    return res;
  };

  const logout = async () => {
    try {
      await apiRequest("/auth/logout", { method: "POST" });
    } finally {
      setUser(null);
      setMfaRequired(false);
    }
  };

  const switchTenant = async (organizationId: string) => {
    const profile = await apiRequest<UserProfile>("/auth/switch-tenant", {
      method: "POST",
      body: JSON.stringify({ organization_id: organizationId }),
    });
    setUser(profile);
  };

  const hasPermission = useCallback(
    (perm: string) => Boolean(user?.permissions.includes(perm)),
    [user]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        mfaRequired,
        refreshUser,
        login,
        register,
        verifyMfa,
        logout,
        switchTenant,
        hasPermission,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return ctx;
}
