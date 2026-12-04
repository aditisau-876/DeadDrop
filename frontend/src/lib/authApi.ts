import {
  clearAccessToken,
  getAccessToken,
  notifySessionLost,
  saveAccessToken,
} from "../auth/authStorage";

const configuredBase = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000/api";
const API_BASE = configuredBase.replace(/\/+$/, "");

/** Required by the backend's CSRF check on cookie-authenticated endpoints. */
const CSRF_HEADERS = { "X-DeadDrop-CSRF": "1" };
const NO_REFRESH_PATHS = ["/api/auth/login", "/api/auth/register", "/api/auth/refresh", "/api/auth/logout"];

function endpoint(path: string): string {
  const cleanPath = path.startsWith("/") ? path : `/${path}`;
  if (API_BASE.endsWith("/api") && cleanPath.startsWith("/api/")) {
    return `${API_BASE}${cleanPath.slice(4)}`;
  }
  return `${API_BASE}${cleanPath}`;
}

export interface AuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: { id: string; email: string; full_name: string; role: "owner" | "trustee" | "admin"; is_active: boolean };
}

async function send(path: string, options: RequestInit, withToken: boolean): Promise<Response> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const token = getAccessToken();
  if (withToken && token) headers.set("Authorization", `Bearer ${token}`);
  try {
    // credentials: "include" lets the HttpOnly refresh cookie reach /api/auth/* only
    // (the cookie is path-scoped, SameSite=Strict).
    return await fetch(endpoint(path), { ...options, headers, credentials: "include" });
  } catch {
    throw new Error(
      "Cannot connect to the DeadDrop backend. Check that the backend is running and VITE_API_BASE_URL is correct.",
    );
  }
}

let inFlightRefresh: Promise<AuthTokenResponse | null> | null = null;

/** Single-flight silent refresh. Returns null when there is no (valid) session. */
export function refreshSession(): Promise<AuthTokenResponse | null> {
  if (!inFlightRefresh) {
    inFlightRefresh = (async () => {
      for (let attempt = 0; attempt < 2; attempt++) {
        const response = await send("/api/auth/refresh", { method: "POST", headers: CSRF_HEADERS }, false);
        if (response.status === 409 && attempt === 0) {
          // Another tab rotated the cookie a moment ago; retry with the new cookie.
          await new Promise((resolve) => setTimeout(resolve, 400));
          continue;
        }
        if (!response.ok) {
          clearAccessToken();
          return null;
        }
        const result = (await response.json()) as AuthTokenResponse;
        saveAccessToken(result.access_token);
        return result;
      }
      clearAccessToken();
      return null;
    })().finally(() => {
      inFlightRefresh = null;
    });
  }
  return inFlightRefresh;
}

export async function signOutRequest(): Promise<void> {
  try {
    await send("/api/auth/logout", { method: "POST", headers: CSRF_HEADERS }, false);
  } finally {
    clearAccessToken();
  }
}

export async function authApiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  let response = await send(path, options, true);

  if (response.status === 401 && !NO_REFRESH_PATHS.includes(path)) {
    // Access tokens are short-lived: refresh once and replay the request.
    const refreshed = await refreshSession();
    if (refreshed) {
      response = await send(path, options, true);
    } else {
      notifySessionLost();
    }
  }

  const payload = (await response.json().catch(() => null)) as { detail?: unknown } | null;

  if (!response.ok) {
    const detail = payload?.detail;
    const message =
      typeof detail === "string"
        ? detail
        : detail !== undefined
          ? JSON.stringify(detail)
          : `Request failed (${response.status}).`;
    throw new Error(message);
  }

  return payload as T;
}
