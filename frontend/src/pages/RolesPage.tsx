import React, { useCallback, useEffect, useState } from 'react';
import { Lock, Plus, Save, ShieldCheck } from 'lucide-react';
import { apiFetch, getSavedUser, hasPermission } from '../api/client';

export const RolesPage: React.FC = () => {
  const me = getSavedUser();
  const canManageRoles = hasPermission('roles.manage') && me?.role === 'SUPER_ADMIN';

  const [roles, setRoles] = useState<any[]>([]);
  const [permissions, setPermissions] = useState<any[]>([]);
  const [editingRole, setEditingRole] = useState<string>('');
  const [draftPerms, setDraftPerms] = useState<Set<string>>(new Set());

  const [createOpen, setCreateOpen] = useState(false);
  const [customForm, setCustomForm] = useState({ name: '', display_name: '', description: '' });
  const [customPerms, setCustomPerms] = useState<Set<string>>(new Set(['dashboard.view', 'cve.view', 'findings.view']));

  const [msg, setMsg] = useState('');
  const [errMsg, setErrMsg] = useState('');
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setErrMsg('');
    try {
      const res = await apiFetch('/roles');
      setRoles(res.roles || []);
      setPermissions(res.all_permissions || []);
    } catch (err: any) {
      setErrMsg(err.message || 'Failed to load RBAC matrix.');
    }
  }, []);

  useEffect(() => {
    let active = true;
    void Promise.resolve().then(() => {
      if (active) return load();
    });
    return () => {
      active = false;
    };
  }, [load]);

  const startEdit = (role: any) => {
    setEditingRole(role.name);
    setDraftPerms(new Set(role.permissions || []));
    setMsg('');
    setErrMsg('');
  };

  const toggleDraftPerm = (code: string) => {
    const next = new Set(draftPerms);
    if (next.has(code)) next.delete(code);
    else next.add(code);
    setDraftPerms(next);
  };

  const saveRolePerms = async () => {
    if (!editingRole) return;
    setSaving(true);
    setMsg('');
    setErrMsg('');
    try {
      await apiFetch(`/roles/${encodeURIComponent(editingRole)}/permissions`, {
        method: 'PUT',
        body: JSON.stringify({ permissions: Array.from(draftPerms) }),
      });
      setMsg(`Updated permission matrix for role ${editingRole}.`);
      setEditingRole('');
      await load();
    } catch (err: any) {
      setErrMsg(err.message || 'Unable to update role permissions.');
    } finally {
      setSaving(false);
    }
  };

  const handleCreateCustomRole = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setMsg('');
    setErrMsg('');
    try {
      await apiFetch('/roles', {
        method: 'POST',
        body: JSON.stringify({
          name: customForm.name.trim().toUpperCase(),
          display_name: customForm.display_name.trim(),
          description: customForm.description.trim(),
          permissions: Array.from(customPerms),
        }),
      });
      setMsg(`Custom role ${customForm.name.trim().toUpperCase()} created.`);
      setCreateOpen(false);
      setCustomForm({ name: '', display_name: '', description: '' });
      await load();
    } catch (err: any) {
      setErrMsg(err.message || 'Failed to create custom role.');
    } finally {
      setSaving(false);
    }
  };

  const categories = Array.from(new Set(permissions.map((p) => p.category)));

  return (
    <div>
      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <ShieldCheck size={20} color="#38bdf8" />
            <div>
              <h3 className="panel-title">Role & Granular Permission Matrix</h3>
              <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Deny-by-default server-enforced authorization across 24 capabilities. SUPER_ADMIN is immutable.
              </span>
            </div>
          </div>
          {canManageRoles && (
            <button type="button" className="btn" onClick={() => setCreateOpen(!createOpen)}>
              <Plus size={14} /> Create Custom Role
            </button>
          )}
        </div>

        {msg && <div className="banner-warn" style={{ borderColor: 'rgba(16, 185, 129, 0.4)' }}>{msg}</div>}
        {errMsg && <div className="banner-warn">{errMsg}</div>}

        <div className="metrics-grid" style={{ marginTop: 12 }}>
          {roles.map((r) => (
            <div className="metric-card" key={r.name}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>{r.display_name}</strong>
                {r.is_system ? <span className="badge badge-info">SYSTEM</span> : <span className="badge badge-ok">CUSTOM</span>}
              </div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}><code>{r.name}</code> | Rank {r.hierarchy_rank}</div>
              <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 6 }}>{r.description}</p>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 10 }}>
                <span style={{ fontSize: 12 }}>Users: <strong>{r.user_count}</strong> | Perms: <strong>{r.permissions.length}</strong></span>
                {canManageRoles && r.name !== 'SUPER_ADMIN' && (
                  editingRole === r.name ? (
                    <div className="controls">
                      <button type="button" className="btn" disabled={saving} onClick={saveRolePerms}><Save size={13} /> Save</button>
                      <button type="button" className="btn-secondary" onClick={() => setEditingRole('')}>Cancel</button>
                    </div>
                  ) : (
                    <button type="button" className="btn-secondary" onClick={() => startEdit(r)}>Edit Matrix</button>
                  )
                )}
                {r.name === 'SUPER_ADMIN' && (
                  <span className="badge badge-unknown"><Lock size={11} /> Protected</span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {createOpen && canManageRoles && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <div className="panel-header">
            <h4 className="panel-title">Create Custom Security Role</h4>
            <button type="button" className="btn-secondary" onClick={() => setCreateOpen(false)}>Cancel</button>
          </div>
          <form onSubmit={handleCreateCustomRole}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
              <div className="form-group">
                <label>Role Identifier *</label>
                <input required value={customForm.name} onChange={(e) => setCustomForm({ ...customForm, name: e.target.value })} placeholder="SOC_LEAD" />
              </div>
              <div className="form-group">
                <label>Display Name *</label>
                <input required value={customForm.display_name} onChange={(e) => setCustomForm({ ...customForm, display_name: e.target.value })} placeholder="SOC Shift Lead" />
              </div>
              <div className="form-group">
                <label>Description</label>
                <input value={customForm.description} onChange={(e) => setCustomForm({ ...customForm, description: e.target.value })} placeholder="Approved operational scope" />
              </div>
            </div>
            <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 8 }}>Select Permissions ({customPerms.size} selected)</div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 6, marginBottom: 12 }}>
              {permissions.map((p) => (
                <label key={p.code} style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={customPerms.has(p.code)}
                    onChange={() => {
                      const next = new Set(customPerms);
                      if (next.has(p.code)) next.delete(p.code);
                      else next.add(p.code);
                      setCustomPerms(next);
                    }}
                  />
                  <code>{p.code}</code>
                </label>
              ))}
            </div>
            <button className="btn" type="submit" disabled={saving}>Create Role</button>
          </form>
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          <h4 className="panel-title">Permission Matrix</h4>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Category</th>
                <th>Permission Identifier</th>
                <th>Description</th>
                {roles.map((r) => (
                  <th key={r.name} style={{ textAlign: 'center' }}>{r.name}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {categories.flatMap((cat) =>
                permissions
                  .filter((p) => p.category === cat)
                  .map((p) => (
                    <tr key={p.code}>
                      <td><span className="badge badge-unknown">{cat}</span></td>
                      <td><code>{p.code}</code></td>
                      <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{p.description}</td>
                      {roles.map((r) => {
                        const isEditingThis = editingRole === r.name;
                        const granted = isEditingThis ? draftPerms.has(p.code) : (r.permissions || []).includes(p.code);
                        return (
                          <td key={`${p.code}-${r.name}`} style={{ textAlign: 'center' }}>
                            {isEditingThis ? (
                              <input
                                type="checkbox"
                                checked={granted}
                                onChange={() => toggleDraftPerm(p.code)}
                              />
                            ) : granted ? (
                              <span className="badge badge-ok">ALLOW</span>
                            ) : (
                              <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>—</span>
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

