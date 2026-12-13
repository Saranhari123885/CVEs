import React, { useCallback, useEffect, useState } from 'react';
import { Eye, EyeOff, KeyRound, Plus, RefreshCw, UserCheck, UserX } from 'lucide-react';
import { apiFetch, getSavedUser, hasPermission } from '../api/client';
import { ConfirmDialog, ConfirmDialogState } from '../components/ConfirmDialog';

export const UsersPage: React.FC = () => {
  const me = getSavedUser();
  const isSuperAdmin = me?.role === 'SUPER_ADMIN';
  const canCreate = hasPermission('users.create');
  const canUpdate = hasPermission('users.update');
  const canSuspend = hasPermission('users.suspend');
  const canResetPwd = hasPermission('users.reset_password');
  const canAssignRole = hasPermission('roles.assign') || hasPermission('roles.manage');
  const [confirmDlg, setConfirmDlg] = useState<ConfirmDialogState | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const [users, setUsers] = useState<any[]>([]);
  const [summary, setSummary] = useState<any>(null);
  const [roles, setRoles] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 15;

  // Filters
  const [search, setSearch] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState('');
  const [deptFilter, setDeptFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState('');
  const [errMsg, setErrMsg] = useState('');

  // One-time credential banner (Option A temp password / Option B setup link)
  const [oneTimeSecret, setOneTimeSecret] = useState<{
    title: string;
    employeeId: string;
    email: string;
    passwordMode: string;
    temporaryPassword?: string;
    setupToken?: string;
    expiresAt?: string;
    note: string;
  } | null>(null);
  const [revealSecret, setRevealSecret] = useState(false);

  // Modals / Drawers
  const [createOpen, setCreateOpen] = useState(false);
  const [editUser, setEditUser] = useState<any | null>(null);
  const [detailData, setDetailData] = useState<any | null>(null);
  const [resetTarget, setResetTarget] = useState<any | null>(null);

  // Create form state
  const [createForm, setCreateForm] = useState({
    employee_id: '',
    full_name: '',
    email: '',
    department: '',
    designation: '',
    role: 'SECURITY_ANALYST',
    account_status: 'ACTIVE',
    password_mode: 'TEMP_PASSWORD' as 'TEMP_PASSWORD' | 'SETUP_LINK',
    initial_password: '',
    force_password_change: true,
    phone_number: '',
    reporting_manager: '',
    description: '',
  });

  // Edit form state
  const [editForm, setEditForm] = useState({
    employee_id: '',
    full_name: '',
    email: '',
    department: '',
    designation: '',
    role: 'SECURITY_ANALYST',
    phone_number: '',
    reporting_manager: '',
    description: '',
  });

  // Reset password form
  const [resetMode, setResetMode] = useState<'TEMP_PASSWORD' | 'SETUP_LINK'>('TEMP_PASSWORD');
  const [customResetPwd, setCustomResetPwd] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setErrMsg('');
    try {
      const p = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
      if (appliedSearch.trim()) p.set('search', appliedSearch.trim());
      if (roleFilter) p.set('role', roleFilter);
      if (deptFilter) p.set('department', deptFilter);
      if (statusFilter) p.set('account_status', statusFilter);

      const res = await apiFetch(`/users?${p.toString()}`);
      setUsers(res.items || []);
      setTotal(res.total || 0);
      setSummary(res.summary || null);
    } catch (err: any) {
      setErrMsg(err.message || 'Failed to load users.');
    } finally {
      setLoading(false);
    }
  }, [appliedSearch, deptFilter, page, roleFilter, statusFilter]);

  const loadRoles = useCallback(async () => {
    try {
      const res = await apiFetch('/roles');
      setRoles(res.roles || []);
    } catch {
      // Optional if caller lacks roles.view
    }
  }, []);

  useEffect(() => {
    let active = true;
    void Promise.resolve().then(() => {
      if (active) {
        void load();
        void loadRoles();
      }
    });
    return () => {
      active = false;
    };
  }, [load, loadRoles]);

  const openDetail = async (userId: number) => {
    setErrMsg('');
    try {
      const res = await apiFetch(`/users/${userId}`);
      setDetailData(res);
    } catch (err: any) {
      setErrMsg(err.message || 'Unable to load user details.');
    }
  };

  const handleCreateEmployee = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    setErrMsg('');
    try {
      const payload: any = {
        employee_id: createForm.employee_id.trim(),
        full_name: createForm.full_name.trim(),
        email: createForm.email.trim(),
        department: createForm.department.trim(),
        designation: createForm.designation.trim(),
        role: createForm.role,
        account_status: createForm.account_status,
        password_mode: createForm.password_mode,
        force_password_change: createForm.force_password_change,
        phone_number: createForm.phone_number.trim() || null,
        reporting_manager: createForm.reporting_manager.trim() || null,
        description: createForm.description.trim() || null,
      };
      if (createForm.password_mode === 'TEMP_PASSWORD' && createForm.initial_password.trim()) {
        payload.initial_password = createForm.initial_password;
      }
      const res = await apiFetch('/users', { method: 'POST', body: JSON.stringify(payload) });
      setOneTimeSecret({
        title: `Account Created for ${res.user.full_name} (${res.user.employee_id})`,
        employeeId: res.user.employee_id,
        email: res.user.email,
        passwordMode: res.password_mode,
        temporaryPassword: res.temporary_password,
        setupToken: res.setup_token,
        expiresAt: res.setup_expires_at,
        note: res.setup_note,
      });
      setRevealSecret(false);
      setCreateOpen(false);
      setCreateForm({
        employee_id: '',
        full_name: '',
        email: '',
        department: '',
        designation: '',
        role: 'SECURITY_ANALYST',
        account_status: 'ACTIVE',
        password_mode: 'TEMP_PASSWORD',
        initial_password: '',
        force_password_change: true,
        phone_number: '',
        reporting_manager: '',
        description: '',
      });
      setMsg(`Employee ${res.user.employee_id} created.`);
      await load();
    } catch (err: any) {
      setErrMsg(err.message || 'Failed to create employee account.');
    }
  };

  const openEdit = (u: any) => {
    setEditUser(u);
    setEditForm({
      employee_id: u.employee_id || '',
      full_name: u.full_name || '',
      email: u.email || '',
      department: u.department || '',
      designation: u.designation || '',
      role: u.role || 'VIEWER',
      phone_number: u.phone_number || '',
      reporting_manager: u.reporting_manager || '',
      description: u.description || '',
    });
  };

  const handleUpdateEmployee = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editUser) return;
    setMsg('');
    setErrMsg('');
    try {
      const payload: any = {
        employee_id: editForm.employee_id.trim(),
        full_name: editForm.full_name.trim(),
        email: editForm.email.trim(),
        department: editForm.department.trim(),
        designation: editForm.designation.trim(),
        phone_number: editForm.phone_number.trim() || null,
        reporting_manager: editForm.reporting_manager.trim() || null,
        description: editForm.description.trim() || null,
      };
      if (canAssignRole && editForm.role !== editUser.role) {
        payload.role = editForm.role;
      }
      await apiFetch(`/users/${editUser.id}`, { method: 'PATCH', body: JSON.stringify(payload) });
      setMsg(`Updated employee ${editForm.full_name}.`);
      setEditUser(null);
      await load();
      if (detailData?.user?.id === editUser.id) {
        await openDetail(editUser.id);
      }
    } catch (err: any) {
      setErrMsg(err.message || 'Update failed.');
    }
  };

  const handleLifecycleAction = (u: any, action: 'suspend' | 'deactivate' | 'reactivate' | 'revoke-sessions' | 'force-password-change') => {
    const labels: Record<string, { title: string; message: string; confirmLabel: string; danger: boolean }> = {
      suspend: {
        title: 'Suspend Employee Account',
        message: `Suspend employee ${u.full_name || u.username} (${u.employee_id || u.id})? Active sessions will be revoked immediately.`,
        confirmLabel: 'Suspend Account',
        danger: true,
      },
      deactivate: {
        title: 'Deactivate Employee Account',
        message: `Deactivate employee ${u.full_name || u.username}? Account login will be blocked and active sessions revoked.`,
        confirmLabel: 'Deactivate Account',
        danger: true,
      },
      reactivate: {
        title: 'Reactivate Employee Account',
        message: `Reactivate employee ${u.full_name || u.username}?`,
        confirmLabel: 'Reactivate Account',
        danger: false,
      },
      'revoke-sessions': {
        title: 'Revoke Active Sessions',
        message: `Revoke all active login sessions for ${u.full_name || u.username}?`,
        confirmLabel: 'Revoke Sessions',
        danger: true,
      },
      'force-password-change': {
        title: 'Force Password Change',
        message: `Require ${u.full_name || u.username} to change password on next login?`,
        confirmLabel: 'Require Change',
        danger: false,
      },
    };
    const meta = labels[action];
    setConfirmDlg({
      title: meta.title,
      message: meta.message,
      confirmLabel: meta.confirmLabel,
      danger: meta.danger,
      onConfirm: async () => {
        setConfirmBusy(true);
        setMsg('');
        setErrMsg('');
        try {
          const res = await apiFetch(`/users/${u.id}/${action}`, { method: 'POST' });
          setMsg(res.message || `Action ${action} completed.`);
          setConfirmDlg(null);
          await load();
          if (detailData?.user?.id === u.id) {
            await openDetail(u.id);
          }
        } catch (err: any) {
          setErrMsg(err.message || `Action ${action} failed.`);
          setConfirmDlg(null);
        } finally {
          setConfirmBusy(false);
        }
      },
    });
  };

  const handleResetPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetTarget) return;
    setMsg('');
    setErrMsg('');
    try {
      const payload: any = { mode: resetMode };
      if (resetMode === 'TEMP_PASSWORD' && customResetPwd.trim()) {
        payload.custom_temporary_password = customResetPwd;
      }
      const res = await apiFetch(`/users/${resetTarget.id}/reset-password`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setOneTimeSecret({
        title: `Password Reset Issued for ${resetTarget.full_name || resetTarget.username}`,
        employeeId: resetTarget.employee_id || '',
        email: resetTarget.email || resetTarget.username,
        passwordMode: res.mode,
        temporaryPassword: res.temporary_password,
        setupToken: res.setup_token || res.reset_token,
        expiresAt: res.expires_at,
        note: res.note || (res.mode === 'SETUP_LINK'
          ? 'SMTP email delivery is disabled locally; hand off this single-use reset token securely.'
          : 'Temporary password issued and active sessions revoked.'),
      });
      setRevealSecret(false);
      setResetTarget(null);
      setCustomResetPwd('');
      setMsg('Password reset generated and active sessions revoked.');
      await load();
    } catch (err: any) {
      setErrMsg(err.message || 'Password reset failed.');
    }
  };

  const statusBadge = (status: string) => {
    if (status === 'ACTIVE') return 'badge-ok';
    if (status === 'PENDING') return 'badge-medium';
    if (status === 'SUSPENDED') return 'badge-high';
    return 'badge-critical';
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const assignableRoles = roles.filter((r) => isSuperAdmin || r.name !== 'SUPER_ADMIN');

  return (
    <div>
      {summary && (
        <div className="metrics-grid" style={{ marginBottom: 16 }}>
          <div className="metric-card">
            <div className="metric-label">Total Users</div>
            <div className="metric-value">{summary.total_users}</div>
          </div>
          <div className="metric-card">
            <div className="metric-label">Active Users</div>
            <div className="metric-value" style={{ color: 'var(--ok)' }}>{summary.active_users}</div>
          </div>
          <div className="metric-card">
            <div className="metric-label">Suspended Users</div>
            <div className="metric-value" style={{ color: 'var(--high)' }}>{summary.suspended_users}</div>
          </div>
          <div className="metric-card">
            <div className="metric-label">Pending Setup</div>
            <div className="metric-value" style={{ color: 'var(--medium)' }}>{summary.pending_users}</div>
          </div>
          <div className="metric-card">
            <div className="metric-label">Users by Role</div>
            <div style={{ fontSize: 12, marginTop: 6, color: 'var(--text-secondary)' }}>
              {Object.entries(summary.users_by_role || {}).map(([r, cnt]) => (
                <div key={r}>{r}: <strong>{String(cnt)}</strong></div>
              ))}
            </div>
          </div>
        </div>
      )}

      {oneTimeSecret && (
        <div className="panel" style={{ marginBottom: 16, borderColor: 'rgba(16, 185, 129, 0.5)', background: 'rgba(16, 185, 129, 0.08)' }}>
          <div className="panel-header">
            <h4 className="panel-title">Single-Display Credential Handoff — {oneTimeSecret.title}</h4>
            <div className="controls">
              <button type="button" className="btn-secondary" onClick={() => setRevealSecret(!revealSecret)}>
                {revealSecret ? <EyeOff size={14} /> : <Eye size={14} />}
                <span>{revealSecret ? 'Hide' : 'Reveal'}</span>
              </button>
              <button type="button" className="btn-secondary" onClick={() => setOneTimeSecret(null)}>Dismiss (Clear from Screen)</button>
            </div>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 8 }}>
            {oneTimeSecret.note} Share this securely out-of-band with <strong>{oneTimeSecret.email}</strong>. It will not be shown again.
          </p>
          {oneTimeSecret.temporaryPassword && (
            <div style={{ fontSize: 13 }}>
              Temporary Password: <code>{revealSecret ? oneTimeSecret.temporaryPassword : '••••••••••••••••'}</code>
            </div>
          )}
          {oneTimeSecret.setupToken && (
            <div style={{ fontSize: 13 }}>
              One-Time Setup / Reset Token: <code>{revealSecret ? oneTimeSecret.setupToken : '••••••••••••••••••••••••'}</code>
              {oneTimeSecret.expiresAt && <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Expires: {new Date(oneTimeSecret.expiresAt).toLocaleString()}</div>}
            </div>
          )}
        </div>
      )}

      {createOpen && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header">
            <h3 className="panel-title">Create Enterprise Employee Account</h3>
            <button type="button" className="btn-secondary" onClick={() => setCreateOpen(false)}>Cancel</button>
          </div>
          <form onSubmit={handleCreateEmployee}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
              <div className="form-group">
                <label>Employee ID *</label>
                <input required value={createForm.employee_id} onChange={(e) => setCreateForm({ ...createForm, employee_id: e.target.value })} placeholder="EMP-1005" />
              </div>
              <div className="form-group">
                <label>Full Name *</label>
                <input required value={createForm.full_name} onChange={(e) => setCreateForm({ ...createForm, full_name: e.target.value })} placeholder="Priya Sharma" />
              </div>
              <div className="form-group">
                <label>Official Email Address *</label>
                <input required type="email" value={createForm.email} onChange={(e) => setCreateForm({ ...createForm, email: e.target.value })} placeholder="priya.sharma@company.com" />
              </div>
              <div className="form-group">
                <label>Department *</label>
                <input required value={createForm.department} onChange={(e) => setCreateForm({ ...createForm, department: e.target.value })} placeholder="Security Operations" />
              </div>
              <div className="form-group">
                <label>Designation *</label>
                <input required value={createForm.designation} onChange={(e) => setCreateForm({ ...createForm, designation: e.target.value })} placeholder="SOC Analyst II" />
              </div>
              <div className="form-group">
                <label>Role / Access Level *</label>
                <select value={createForm.role} onChange={(e) => setCreateForm({ ...createForm, role: e.target.value })}>
                  {(assignableRoles.length > 0 ? assignableRoles : [{ name: 'SECURITY_ADMIN', display_name: 'Security Admin' }, { name: 'SECURITY_ANALYST', display_name: 'Security Analyst' }, { name: 'VIEWER', display_name: 'Viewer (Read-Only)' }]).map((r) => (
                    <option key={r.name} value={r.name}>{r.display_name} ({r.name})</option>
                  ))}
                </select>
              </div>
              <div className="form-group">
                <label>Account Status *</label>
                <select value={createForm.account_status} onChange={(e) => setCreateForm({ ...createForm, account_status: e.target.value })}>
                  <option value="ACTIVE">ACTIVE</option>
                  <option value="PENDING">PENDING</option>
                  <option value="SUSPENDED">SUSPENDED</option>
                </select>
              </div>
              <div className="form-group">
                <label>Initial Credential Option *</label>
                <select value={createForm.password_mode} onChange={(e) => setCreateForm({ ...createForm, password_mode: e.target.value as any })}>
                  <option value="TEMP_PASSWORD">Option A: Generate Temporary Password (Single-Display)</option>
                  <option value="SETUP_LINK">Option B: Generate One-Time Setup Link / Token</option>
                </select>
              </div>
              {createForm.password_mode === 'TEMP_PASSWORD' && (
                <div className="form-group">
                  <label>Custom Temp Password (optional — blank = auto-generate)</label>
                  <input type="password" minLength={12} value={createForm.initial_password} onChange={(e) => setCreateForm({ ...createForm, initial_password: e.target.value })} placeholder="Min 12 chars or leave blank" />
                </div>
              )}
              <div className="form-group">
                <label>Phone Number (optional)</label>
                <input value={createForm.phone_number} onChange={(e) => setCreateForm({ ...createForm, phone_number: e.target.value })} placeholder="+91..." />
              </div>
              <div className="form-group">
                <label>Reporting Manager (optional)</label>
                <input value={createForm.reporting_manager} onChange={(e) => setCreateForm({ ...createForm, reporting_manager: e.target.value })} placeholder="CISO / SOC Lead" />
              </div>
              <div className="form-group">
                <label>Notes / Description (optional)</label>
                <input value={createForm.description} onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })} placeholder="Team or scope notes" />
              </div>
            </div>
            {createForm.password_mode === 'TEMP_PASSWORD' && (
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, margin: '6px 0 12px' }}>
                <input type="checkbox" checked={createForm.force_password_change} onChange={(e) => setCreateForm({ ...createForm, force_password_change: e.target.checked })} />
                Force password change on first login
              </label>
            )}
            <button className="btn" type="submit">Create Employee Account</button>
          </form>
        </div>
      )}

      {editUser && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header">
            <h4 className="panel-title">Edit Employee: {editUser.full_name} ({editUser.employee_id})</h4>
            <button type="button" className="btn-secondary" onClick={() => setEditUser(null)}>Cancel</button>
          </div>
          <form onSubmit={handleUpdateEmployee} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 12 }}>
            <div className="form-group"><label>Employee ID</label><input required value={editForm.employee_id} onChange={(e) => setEditForm({ ...editForm, employee_id: e.target.value })} /></div>
            <div className="form-group"><label>Full Name</label><input required value={editForm.full_name} onChange={(e) => setEditForm({ ...editForm, full_name: e.target.value })} /></div>
            <div className="form-group"><label>Official Email</label><input required type="email" value={editForm.email} onChange={(e) => setEditForm({ ...editForm, email: e.target.value })} /></div>
            <div className="form-group"><label>Department</label><input required value={editForm.department} onChange={(e) => setEditForm({ ...editForm, department: e.target.value })} /></div>
            <div className="form-group"><label>Designation</label><input required value={editForm.designation} onChange={(e) => setEditForm({ ...editForm, designation: e.target.value })} /></div>
            <div className="form-group">
              <label>Assigned Role</label>
              <select disabled={!canAssignRole || editUser.id === me?.id} value={editForm.role} onChange={(e) => setEditForm({ ...editForm, role: e.target.value })}>
                {roles.map((r) => (
                  <option key={r.name} value={r.name} disabled={!isSuperAdmin && r.name === 'SUPER_ADMIN'}>
                    {r.display_name} ({r.name})
                  </option>
                ))}
              </select>
            </div>
            <div className="form-group"><label>Phone Number</label><input value={editForm.phone_number} onChange={(e) => setEditForm({ ...editForm, phone_number: e.target.value })} /></div>
            <div className="form-group"><label>Reporting Manager</label><input value={editForm.reporting_manager} onChange={(e) => setEditForm({ ...editForm, reporting_manager: e.target.value })} /></div>
            <div className="form-group"><label>Description</label><input value={editForm.description} onChange={(e) => setEditForm({ ...editForm, description: e.target.value })} /></div>
            <div style={{ display: 'flex', alignItems: 'end', paddingBottom: 12 }}>
              <button className="btn" type="submit">Save Changes</button>
            </div>
          </form>
        </div>
      )}

      {resetTarget && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header">
            <h4 className="panel-title">Reset Password for {resetTarget.full_name} ({resetTarget.employee_id})</h4>
            <button type="button" className="btn-secondary" onClick={() => setResetTarget(null)}>Cancel</button>
          </div>
          <form onSubmit={handleResetPasswordSubmit} className="controls">
            <select value={resetMode} onChange={(e) => setResetMode(e.target.value as any)}>
              <option value="TEMP_PASSWORD">Option A: Generate Temporary Password (Forces First-Login Change)</option>
              <option value="SETUP_LINK">Option B: Generate Single-Use Password Reset Link Token</option>
            </select>
            {resetMode === 'TEMP_PASSWORD' && (
              <input
                type="password"
                minLength={12}
                placeholder="Optional custom temp password (min 12 chars)"
                value={customResetPwd}
                onChange={(e) => setCustomResetPwd(e.target.value)}
              />
            )}
            <button className="btn" type="submit">Issue Reset & Revoke Sessions</button>
          </form>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: detailData ? '1.6fr 1fr' : '1fr', gap: 16 }}>
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Enterprise Employee Directory ({total})</h3>
            <div className="controls">
              <input
                placeholder="Search ID, name, email..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    if (page === 1 && appliedSearch === search) load();
                    else {
                      setAppliedSearch(search);
                      setPage(1);
                    }
                  }
                }}
              />
              <select aria-label="Filter by role" value={roleFilter} onChange={(e) => { setPage(1); setRoleFilter(e.target.value); }}>
                <option value="">All Roles</option>
                {(roles.length > 0 ? roles : [{ name: 'SUPER_ADMIN' }, { name: 'SECURITY_ADMIN' }, { name: 'SECURITY_ANALYST' }, { name: 'VIEWER' }]).map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}
              </select>
              <select aria-label="Filter by department" value={deptFilter} onChange={(e) => { setPage(1); setDeptFilter(e.target.value); }}>
                <option value="">All Departments</option>
                {(summary?.departments || []).map((d: string) => <option key={d} value={d}>{d}</option>)}
              </select>
              <select aria-label="Filter by status" value={statusFilter} onChange={(e) => { setPage(1); setStatusFilter(e.target.value); }}>
                <option value="">All Statuses</option>
                <option value="ACTIVE">ACTIVE</option>
                <option value="PENDING">PENDING</option>
                <option value="SUSPENDED">SUSPENDED</option>
                <option value="DEACTIVATED">DEACTIVATED</option>
              </select>
              <button type="button" className="btn-secondary" aria-label="Refresh employee list" onClick={() => { if (page === 1 && appliedSearch === search) load(); else { setAppliedSearch(search); setPage(1); } }}><RefreshCw size={14} /></button>
              {canCreate && (
                <button type="button" className="btn" onClick={() => setCreateOpen(!createOpen)}>
                  <Plus size={14} /> Create Employee
                </button>
              )}
            </div>
          </div>

          {msg && <div className="banner-warn" style={{ borderColor: 'rgba(16, 185, 129, 0.4)' }}>{msg}</div>}
          {errMsg && <div className="banner-warn">{errMsg}</div>}
          {loading && <p style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Loading employee records...</p>}

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Employee ID</th>
                  <th>Employee Name</th>
                  <th>Official Email</th>
                  <th>Department</th>
                  <th>Designation</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Last Login</th>
                  <th>Created At</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const protectedSuper = u.role === 'SUPER_ADMIN' && !isSuperAdmin;
                  return (
                    <tr key={u.id}>
                      <td><code>{u.employee_id || `USR-${u.id}`}</code></td>
                      <td>
                        <strong>{u.full_name || u.username}</strong>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>@{u.username}</div>
                      </td>
                      <td>{u.email || '—'}</td>
                      <td>{u.department || '—'}</td>
                      <td>{u.designation || '—'}</td>
                      <td><span className="badge badge-info">{u.role}</span></td>
                      <td>
                        <span className={`badge ${statusBadge(u.account_status)}`}>{u.account_status}</span>
                        {u.must_change_password && <div style={{ fontSize: 10, color: 'var(--medium)' }}>PWD CHANGE REQ</div>}
                      </td>
                      <td style={{ fontSize: 11 }}>{u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}</td>
                      <td style={{ fontSize: 11 }}>{u.created_at ? new Date(u.created_at).toLocaleDateString() : '—'}</td>
                      <td>
                        <div className="controls">
                          <button type="button" className="btn-secondary" onClick={() => openDetail(u.id)}>View</button>
                          {canUpdate && !protectedSuper && (
                            <button type="button" className="btn-secondary" onClick={() => openEdit(u)}>Edit</button>
                          )}
                          {canSuspend && !protectedSuper && u.id !== me?.id && (
                            u.account_status === 'ACTIVE' ? (
                              <button type="button" className="btn-secondary" title="Suspend" onClick={() => handleLifecycleAction(u, 'suspend')}>
                                <UserX size={13} />
                              </button>
                            ) : (
                              <button type="button" className="btn-secondary" title="Reactivate" onClick={() => handleLifecycleAction(u, 'reactivate')}>
                                <UserCheck size={13} />
                              </button>
                            )
                          )}
                          {canResetPwd && !protectedSuper && (
                            <button type="button" className="btn-secondary" title="Reset Password" onClick={() => setResetTarget(u)}>
                              <KeyRound size={13} />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="controls" style={{ justifyContent: 'space-between', marginTop: 12 }}>
            <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Page {page} of {totalPages}</span>
            <div className="controls">
              <button type="button" className="btn-secondary" disabled={page <= 1} onClick={() => setPage(page - 1)}>Prev</button>
              <button type="button" className="btn-secondary" disabled={page >= totalPages} onClick={() => setPage(page + 1)}>Next</button>
            </div>
          </div>
        </div>

        {detailData && (
          <div className="panel" style={{ alignSelf: 'start' }}>
            <div className="panel-header">
              <h4 className="panel-title">{detailData.user.full_name} ({detailData.user.employee_id})</h4>
              <button type="button" className="btn-secondary" onClick={() => setDetailData(null)}>Close</button>
            </div>
            <div style={{ fontSize: 12, display: 'grid', gap: 6 }}>
              <div><strong>Email:</strong> {detailData.user.email}</div>
              <div><strong>Department / Role:</strong> {detailData.user.department} — <span className="badge badge-info">{detailData.user.role}</span></div>
              <div><strong>Designation:</strong> {detailData.user.designation}</div>
              <div><strong>Reporting Manager:</strong> {detailData.user.reporting_manager || 'N/A'}</div>
              <div><strong>Status:</strong> <span className={`badge ${statusBadge(detailData.user.account_status)}`}>{detailData.user.account_status}</span></div>
              <div><strong>Failed Logins:</strong> {detailData.user.failed_login_attempts}</div>
            </div>

            {!(detailData.user.role === 'SUPER_ADMIN' && !isSuperAdmin) && (
              <div className="controls" style={{ marginTop: 12 }}>
                {canSuspend && detailData.user.id !== me?.id && (
                  <>
                    <button type="button" className="btn-secondary" onClick={() => handleLifecycleAction(detailData.user, 'deactivate')}>Deactivate</button>
                    <button type="button" className="btn-secondary" onClick={() => handleLifecycleAction(detailData.user, 'revoke-sessions')}>Revoke Sessions</button>
                  </>
                )}
                {canResetPwd && (
                  <button type="button" className="btn-secondary" onClick={() => handleLifecycleAction(detailData.user, 'force-password-change')}>Force Pwd Change</button>
                )}
              </div>
            )}

            <h5 style={{ marginTop: 14, marginBottom: 6 }}>Effective Permissions ({detailData.permissions?.length || 0})</h5>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
              {(detailData.permissions || []).map((p: string) => (
                <span key={p} className="badge badge-info" style={{ fontSize: 10 }}>{p}</span>
              ))}
            </div>

            <h5 style={{ marginTop: 14, marginBottom: 6 }}>Recent Sessions</h5>
            {(detailData.sessions || []).slice(0, 5).map((s: any) => (
              <div key={s.id} style={{ borderTop: '1px solid var(--border)', padding: '6px 0', fontSize: 11 }}>
                <div><strong>IP:</strong> {s.ip_address || 'N/A'} {s.is_revoked ? <span className="badge badge-critical">REVOKED</span> : <span className="badge badge-ok">ACTIVE</span>}</div>
                <div style={{ color: 'var(--text-muted)' }}>Created: {new Date(s.created_at).toLocaleString()}</div>
              </div>
            ))}

            <h5 style={{ marginTop: 14, marginBottom: 6 }}>Account Audit History</h5>
            {(detailData.audit_history || []).length === 0 && (
              <p style={{ fontSize: 11, color: 'var(--text-muted)' }}>No recorded account events yet.</p>
            )}
            {(detailData.audit_history || []).slice(0, 8).map((a: any) => (
              <div key={a.id} style={{ borderTop: '1px solid var(--border)', padding: '6px 0', fontSize: 11 }}>
                <div><strong>{a.action}</strong> by {a.actor_username}</div>
                <div style={{ color: 'var(--text-muted)' }}>{new Date(a.created_at).toLocaleString()}</div>
              </div>
            ))}
          </div>
        )}
      </div>
      <ConfirmDialog dialog={confirmDlg} busy={confirmBusy} onCancel={() => setConfirmDlg(null)} />
    </div>
  );
};
