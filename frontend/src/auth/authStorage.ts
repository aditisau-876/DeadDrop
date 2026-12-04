/**
 * Access-token holder.
 *
 * The short-lived access token lives ONLY in memory: it is never written to
 * localStorage, sessionStorage or IndexedDB, so injected script cannot read a
 * persisted credential. Session continuity comes from the HttpOnly refresh cookie
 * (unreadable from JavaScript) and a silent refresh at page load.
 */
let accessToken: string | null = null;
const listeners = new Set<() => void>();

// Remove the token key written by previous versions that used sessionStorage.
try {
  sessionStorage.removeItem("deaddrop_access_token");
} catch {
  /* storage may be unavailable */
}

export function getAccessToken(): string | null {
  return accessToken;
}

export function saveAccessToken(token: string): void {
  accessToken = token;
}

export function clearAccessToken(): void {
  accessToken = null;
}

/** Called when the session can no longer be refreshed (revoked, expired, replayed). */
export function onSessionLost(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function notifySessionLost(): void {
  listeners.forEach((listener) => listener());
}
