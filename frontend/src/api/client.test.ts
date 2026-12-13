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

  it('does not trigger session refresh when /auth/logout returns 401', async () => {
    vi.stubGlobal('document', { cookie: 'cvewatch_csrf=CSRF_LOGOUT_VAL' });
    const mockFetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 401,
      statusText: 'Unauthorized',
      json: async () => ({ detail: 'Session expired' }),
    });
    vi.stubGlobal('fetch', mockFetch);

    await expect(apiFetch('/auth/logout', { method: 'POST' })).rejects.toMatchObject({ status: 401 });
    expect(mockFetch).toHaveBeenCalledTimes(1);
    expect(mockFetch.mock.calls[0][0]).toBe('/api/v1/auth/logout');
    expect(mockFetch.mock.calls[0][1].headers['X-CSRF-Token']).toBe('CSRF_LOGOUT_VAL');
  });

  it('preserves multi-version CVSS metadata fields returned by /cves/{cve_id}', async () => {
    vi.stubGlobal('document', { cookie: '' });
    const sampleCve = {
      cve_id: 'CVE-2026-149676',
      cvss_score: 8.1,
      cvss_version: '3.1',
      cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cvss_display_policy: 'CVSS_V31_PRIMARY_THEN_V40_BY_SOURCE_PRECEDENCE',
      cvss_details: {
        '3.1': { score: 8.1, severity: 'HIGH', source: 'NVD' },
        '4.0': { score: 9.2, severity: 'CRITICAL', source: 'NVD' },
      },
      cvss_metrics: [
        { cvss_version: '3.1', source_name: 'NVD', base_score: 8.1, is_primary_display: true },
        { cvss_version: '4.0', source_name: 'NVD', base_score: 9.2, is_primary_display: false },
      ],
    };
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => sampleCve,
    });
    vi.stubGlobal('fetch', mockFetch);

    const data = await apiFetch<typeof sampleCve>('/cves/CVE-2026-149676');
    expect(data.cvss_version).toBe('3.1');
    expect(data.cvss_details['4.0'].score).toBe(9.2);
    expect(data.cvss_metrics).toHaveLength(2);
  });
});
