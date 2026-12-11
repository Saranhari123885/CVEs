import type { AuthUser } from '../types';

const API_BASE = '/api/v1';

// In-memory only user profile (never store auth tokens or secrets in localStorage/sessionStorage)
let inMemoryUser: AuthUser | null = null;
let onSessionExpiredCallback: (() => void) | null = null;
let refreshInFlight: Promise<boolean> | null = null;

// Immediately scrub legacy localStorage keys if an older build stored them
try {
  localStorage.removeItem('cvewatch_token');
  localStorage.removeItem('cvewatch_user');
} catch {
  // Ignore storage restrictions
}

export function setSessionExpiredHandler(cb: (() => void) | null): void {
  onSessionExpiredCallback = cb;
}

export function setCurrentUser(user: AuthUser | null): void {
  inMemoryUser = user;
}

export function getSavedUser(): AuthUser | null {
  return inMemoryUser;
}

export function hasPermission(perm: string): boolean {
  if (!inMemoryUser || inMemoryUser.requires_password_change) return false;
  if (inMemoryUser.role === 'SUPER_ADMIN') return true;
  return Array.isArray(inMemoryUser.permissions) && inMemoryUser.permissions.includes(perm);
}

export function isAdminUser(): boolean {
  if (!inMemoryUser || inMemoryUser.requires_password_change) return false;
  return inMemoryUser.role === 'SUPER_ADMIN' || inMemoryUser.role === 'SECURITY_ADMIN';
}

export function clearAuth(): void {
  inMemoryUser = null;
  try {
    localStorage.removeItem('cvewatch_token');
    localStorage.removeItem('cvewatch_user');
  } catch {
    // Ignore storage restrictions
  }
}

export function getCookie(name: string): string | null {
  if (typeof document === 'undefined' || !document.cookie) return null;
  const pairs = document.cookie.split(';');
  for (const part of pairs) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

function attachCsrfIfMutating(method: string | undefined, headers: Record<string, string>): void {
  const upper = (method || 'GET').toUpperCase();
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(upper)) {
    const csrf = getCookie('cvewatch_csrf');
    if (csrf) {
      headers['X-CSRF-Token'] = csrf;
    }
  }
}

export async function tryRefreshSession(): Promise<boolean> {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    try {
      const headers: Record<string, string> = {};
      attachCsrfIfMutating('POST', headers);
      const res = await fetch(`${API_BASE}/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers,
      });
      return res.ok;
    } catch {
      return false;
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

export async function apiFetch<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string> | undefined),
  };
  if (!(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  attachCsrfIfMutating(options.method, headers);

  let res = await fetch(`${API_BASE}${path}`, {
    ...options,
    credentials: 'include',
    headers,
  });

  const skipRefreshPaths = ['/auth/login', '/auth/logout', '/auth/refresh', '/auth/forgot-password', '/auth/reset-password', '/auth/setup-password'];
  if (res.status === 401 && !skipRefreshPaths.some((p) => path.startsWith(p))) {
    const refreshed = await tryRefreshSession();
    if (refreshed) {
      const retryHeaders: Record<string, string> = {
        ...(options.headers as Record<string, string> | undefined),
      };
      if (!(options.body instanceof FormData) && !retryHeaders['Content-Type']) {
        retryHeaders['Content-Type'] = 'application/json';
      }
      attachCsrfIfMutating(options.method, retryHeaders);
      res = await fetch(`${API_BASE}${path}`, {
        ...options,
        credentials: 'include',
        headers: retryHeaders,
      });
    }
  }

  if (res.status === 401) {
    if (!skipRefreshPaths.some((p) => path.startsWith(p))) {
      clearAuth();
      onSessionExpiredCallback?.();
    }
    const errBody = await res.json().catch(() => ({ detail: 'Unauthorized' }));
    const err = new Error(errBody.detail || 'Unauthorized');
    (err as any).status = 401;
    throw err;
  }

  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ detail: res.statusText }));
    const err = new Error(errBody.detail || 'API request failed');
    (err as any).status = res.status;
    throw err;
  }

  if (res.status === 204) {
    return {} as T;
  }
  return res.json();
}

export async function downloadCsv(path: string, filename: string): Promise<void> {
  let res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
  });
  if (res.status === 401) {
    const refreshed = await tryRefreshSession();
    if (refreshed) {
      res = await fetch(`${API_BASE}${path}`, {
        credentials: 'include',
      });
    } else {
      if (onSessionExpiredCallback) onSessionExpiredCallback();
      throw new Error('Session expired. Please sign in again.');
    }
  }
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ detail: 'Report export failed' }));
    throw new Error(errBody.detail || 'Report export failed');
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
