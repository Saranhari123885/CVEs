import { beforeEach, describe, expect, it, vi } from 'vitest';
import { apiFetch, clearAuth, getSavedUser, hasPermission, setCurrentUser } from './client';
import type { AuthUser } from '../types';

const SAMPLE_ANALYST: AuthUser = {
  id: 2,
  username: 'analyst_1',
  role: 'SECURITY_ANALYST',
  account_status: 'ACTIVE',
  is_active: true,
  must_change_password: false,
  permissions: ['dashboard.view', 'findings.view', 'findings.investigate'],
};

describe('Frontend API client & RBAC helpers', () => {
  beforeEach(() => {
    clearAuth();
    vi.restoreAllMocks();
  });

  it('stores user state strictly in memory and evaluates permissions accurately', () => {
    expect(getSavedUser()).toBeNull();
    expect(hasPermission('dashboard.view')).toBe(false);

    setCurrentUser(SAMPLE_ANALYST);
    expect(getSavedUser()?.username).toBe('analyst_1');
    expect(hasPermission('findings.investigate')).toBe(true);
    expect(hasPermission('users.create')).toBe(false);

    clearAuth();
    expect(getSavedUser()).toBeNull();
    expect(hasPermission('findings.investigate')).toBe(false);
  });

  it('attaches X-CSRF-Token from cookie on mutating requests and preserves HTTP status on errors', async () => {
    vi.stubGlobal('document', { cookie: 'cvewatch_csrf=CSRF_TEST_VAL; other=1' });
    const mockFetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 403,
      statusText: 'Forbidden',
      json: async () => ({ detail: 'Permission denied' }),
    });
    vi.stubGlobal('fetch', mockFetch);

    await expect(apiFetch('/users', { method: 'POST', body: '{}' })).rejects.toMatchObject({
      message: 'Permission denied',
      status: 403,
    });

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [, reqInit] = mockFetch.mock.calls[0];
    expect(reqInit.credentials).toBe('include');
    expect(reqInit.headers['X-CSRF-Token']).toBe('CSRF_TEST_VAL');
  });
});
