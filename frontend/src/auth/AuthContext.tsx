import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { authApiRequest, refreshSession, signOutRequest } from "../lib/authApi";
import { clearAccessToken, onSessionLost, saveAccessToken } from "./authStorage";

export type UserRole = "owner" | "trustee" | "admin";

export interface AuthUser {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
}

interface AuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: AuthUser;
}

interface AuthContextValue {
  user: AuthUser | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (fullName: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  // The access token is memory-only, so a page load starts by silently refreshing from
  // the HttpOnly cookie. No cookie or an invalid one simply means "signed out".
  const refreshUser = useCallback(async () => {
    try {
      const session = await refreshSession();
      setUser(session ? session.user : null);
    } catch {
      clearAccessToken();
      setUser(null);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  // A request that could not be refreshed (revoked, expired or replayed session).
  useEffect(() => onSessionLost(() => setUser(null)), []);

  const login = useCallback(async (email: string, password: string) => {
    const result = await authApiRequest<AuthTokenResponse>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email: email.trim(), password }),
    });
    saveAccessToken(result.access_token);
    setUser(result.user);
  }, []);

  const register = useCallback(async (fullName: string, email: string, password: string) => {
    // The backend returns a token response and signs the new owner in.
    const result = await authApiRequest<AuthTokenResponse>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({
        full_name: fullName.trim(),
        email: email.trim(),
        password,
      }),
    });
    saveAccessToken(result.access_token);
    setUser(result.user);
  }, []);

  const logout = useCallback(async () => {
    await signOutRequest(); // revokes the refresh-token family server-side and clears the cookie
    setUser(null);
  }, []);

  const value = useMemo<AuthContextValue>(() => ({
    user,
    isLoading,
    isAuthenticated: Boolean(user),
    login,
    register,
    logout,
    refreshUser,
  }), [user, isLoading, login, register, logout, refreshUser]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider.");
  return context;
}
