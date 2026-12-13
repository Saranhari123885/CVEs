import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch, hasPermission } from '../api/client';
import { ConfirmDialog, ConfirmDialogState } from '../components/ConfirmDialog';

export const TelegramPage: React.FC = () => {
  const isAdmin = hasPermission('telegram.manage_recipients') || hasPermission('notifications.manage');
  const [confirmDlg, setConfirmDlg] = useState<ConfirmDialogState | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const [status, setStatus] = useState<any>(null);
  const [recipients, setRecipients] = useState<any[]>([]);
  const [myRegistrations, setMyRegistrations] = useState<any[]>([]);
  const [linkTokens, setLinkTokens] = useState<any[]>([]);
  const [history, setHistory] = useState<any[]>([]);
  const [historyFilter, setHistoryFilter] = useState<string>('');
  const [recipientFilter, setRecipientFilter] = useState<string>('');

  const [msg, setMsg] = useState<string>('');
  const [errMsg, setErrMsg] = useState<string>('');
  const [testingConn, setTestingConn] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);

  // Account-linking form state
  const [generatedToken, setGeneratedToken] = useState<any>(null);
  const [linkTokenInput, setLinkTokenInput] = useState('');
  const [chatIdInput, setChatIdInput] = useState('');
  const [fullNameInput, setFullNameInput] = useState('');
  const roleTitleInput = 'Security Analyst';
  const [minPriorityInput, setMinPriorityInput] = useState('P2');

  // Test notification state
  const [selectedRecipientId, setSelectedRecipientId] = useState<string>('');
  const [sendingTest, setSendingTest] = useState(false);
  const [retrying, setRetrying] = useState(false);

  // Local editable policy
  const [policyForm, setPolicyForm] = useState({
    CRITICAL: true,
    HIGH: true,
    MEDIUM: false,
    LOW: false,
    notify_on_escalation: true,
    notify_on_status_change: true,
    notify_resolved: false,
  });

  const loadAll = useCallback(async () => {
    const [st, hist, myReg, tokRes] = await Promise.all([
      apiFetch<any>('/telegram/status'),
      apiFetch<any>(`/telegram/history${historyFilter ? `?status=${encodeURIComponent(historyFilter)}` : ''}`),
      apiFetch<any>('/telegram/my-registration'),
      apiFetch<any>('/telegram/link-tokens'),
    ]);
    setStatus(st);
    setHistory(hist.items || []);
    setMyRegistrations(myReg.items || []);
    setLinkTokens(tokRes.items || []);
    if (st?.policy) {
      setPolicyForm({
        CRITICAL: !!st.policy.severities?.CRITICAL,
        HIGH: !!st.policy.severities?.HIGH,
        MEDIUM: !!st.policy.severities?.MEDIUM,
        LOW: !!st.policy.severities?.LOW,
        notify_on_escalation: !!st.policy.notify_on_escalation,
        notify_on_status_change: !!st.policy.notify_on_status_change,
        notify_resolved: !!st.policy.notify_resolved,
      });
    }
    if (isAdmin) {
      const recRes = await apiFetch<any>(
        `/telegram/recipients${recipientFilter ? `?status=${encodeURIComponent(recipientFilter)}` : ''}`
      );
      const items = recRes.items || [];
      setRecipients(items);
      const firstApproved = items.find((r: any) => r.status === 'APPROVED' && r.is_active);
      if (firstApproved) {
        setSelectedRecipientId((prev) => prev || String(firstApproved.id));
      }
    }
  }, [historyFilter, isAdmin, recipientFilter]);

  useEffect(() => {
    let active = true;
    void Promise.resolve()
      .then(() => {
        if (active) return loadAll();
      })
      .catch((e: any) => {
        if (active) setErrMsg(e.message || 'Failed to load Telegram dashboard');
      });
    return () => {
      active = false;
    };
  }, [loadAll]);

  const handleTestConnection = async () => {
    setMsg('');
    setErrMsg('');
    setTestingConn(true);
    try {
      const res = await apiFetch<any>('/telegram/test-connection', { method: 'POST' });
      if (res.ok) {
        setMsg(`Bot connected successfully: @${res.bot_username} (ID: ${res.bot_id})`);
      } else {
        setErrMsg(`Bot connection test failed: ${res.error_message || 'Unknown error'}`);
      }
      await loadAll();
    } catch (e: any) {
      setErrMsg(e.message);
    } finally {
      setTestingConn(false);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    setErrMsg('');
    setSavingPolicy(true);
    try {
      await apiFetch('/telegram/policy', {
        method: 'PUT',
        body: JSON.stringify(policyForm),
      });
      setMsg('Telegram alert severity policy updated.');
      await loadAll();
    } catch (e: any) {
      setErrMsg(e.message);
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleGenerateToken = async () => {
    setMsg('');
    setErrMsg('');
    try {
      const res = await apiFetch<any>('/telegram/link-token', { method: 'POST' });
      setGeneratedToken(res);
      setLinkTokenInput(res.link_token);
      setMsg(
        `Generated single-use linking token (valid for ${res.ttl_days || 90} days, expires ${new Date(
          res.expires_at
        ).toLocaleString()}).`
      );
      await loadAll();
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  const handleRevokeLinkToken = async (tokenId: number) => {
    setMsg('');
    setErrMsg('');
    try {
      await apiFetch(`/telegram/link-tokens/${tokenId}/revoke`, { method: 'POST' });
      setMsg('Linking invitation token revoked immediately.');
      await loadAll();
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  const handleSyncStartUpdates = async () => {
    setMsg('');
    setErrMsg('');
    try {
      const res = await apiFetch<any>('/telegram/sync-start-updates', { method: 'POST' });
      setMsg(`Synced Telegram /start updates: ${res.registered_count} new pending recipient(s), ${res.skipped} skipped.`);
      await loadAll();
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  const handleRegisterChat = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    setErrMsg('');
    try {
      const res = await apiFetch<any>('/telegram/register', {
        method: 'POST',
        body: JSON.stringify({
          link_token: linkTokenInput.trim(),
          telegram_chat_id: chatIdInput.trim(),
          full_name: fullNameInput.trim() || null,
          role_title: roleTitleInput.trim() || 'Security Analyst',
          min_priority: minPriorityInput,
        }),
      });
      setMsg(`Registered chat ${res.masked_chat_id} with status PENDING. Administrator approval required.`);
      setChatIdInput('');
      setLinkTokenInput('');
      setGeneratedToken(null);
      await loadAll();
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  const handleRecipientAction = async (id: number, action: 'approve' | 'reject' | 'disable' | 'enable' | 'revoke') => {
    setMsg('');
    setErrMsg('');
    try {
      const res = await apiFetch<any>(`/telegram/recipients/${id}/${action}`, { method: 'POST' });
      setMsg(`Recipient ${res.full_name} (${res.masked_chat_id}) updated to ${res.status}.`);
      await loadAll();
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  const handleRemoveRecipient = (r: any) => {
    setConfirmDlg({
      title: 'Remove Telegram Recipient',
      message: `Remove Telegram recipient ${r.full_name} (${r.masked_chat_id})? Delivery audit history will be preserved.`,
      confirmLabel: 'Remove Recipient',
      danger: true,
      onConfirm: async () => {
        setConfirmBusy(true);
        setMsg('');
        setErrMsg('');
        try {
          const res = await apiFetch<any>(`/telegram/recipients/${r.id}`, { method: 'DELETE' });
          setMsg(`Removed Telegram recipient ${res.full_name} (${res.masked_chat_id}).`);
          setConfirmDlg(null);
          await loadAll();
        } catch (e: any) {
          setErrMsg(e.message);
          setConfirmDlg(null);
        } finally {
          setConfirmBusy(false);
        }
      },
    });
  };

  const handleSendTest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedRecipientId) return;
    setMsg('');
    setErrMsg('');
    setSendingTest(true);
    try {
      const res = await apiFetch<any>('/telegram/send-test', {
        method: 'POST',
        body: JSON.stringify({ recipient_id: Number(selectedRecipientId) }),
      });
      if (res.status === 'ACCEPTED') {
        setMsg(`Test notification ACCEPTED by Telegram (message_id=${res.provider_message_id}, recipient=${res.recipient}).`);
      } else {
        setErrMsg(`Test notification status ${res.status}: ${res.error_message || 'Delivery failed'}`);
      }
      await loadAll();
    } catch (e: any) {
      setErrMsg(e.message);
    } finally {
      setSendingTest(false);
    }
  };

  const handleRetryFailed = async () => {
    setMsg('');
    setErrMsg('');
    setRetrying(true);
    try {
      const res = await apiFetch<any>('/telegram/retry-failed', { method: 'POST' });
      setMsg(`Retry completed: retried=${res.retried}, accepted=${res.accepted}, still_pending=${res.still_pending}, failed=${res.failed}.`);
      await loadAll();
    } catch (e: any) {
      setErrMsg(e.message);
    } finally {
      setRetrying(false);
    }
  };

  const approvedRecipients = recipients.filter((r) => r.status === 'APPROVED' && r.is_active);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {msg && <div className="badge badge-ok" style={{ padding: '10px 14px', fontSize: 13 }}>{msg}</div>}
      {errMsg && <div className="banner-warn">{errMsg}</div>}

      {/* Section A: Telegram Configuration & Policy */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 18 }}>
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">A. Telegram Bot Configuration & Status</h3>
            <span className={`badge ${status?.enabled && status?.token_configured ? 'badge-ok' : 'badge-unknown'}`}>
              {status?.enabled ? 'ENABLED' : 'DISABLED'}
            </span>
          </div>

          {status && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 13 }}>
              <div><strong>Bot Token Configured:</strong> {status.token_configured ? 'Yes (hidden from UI/logs)' : 'No'}</div>
              <div><strong>Parse Mode:</strong> <code>{status.parse_mode}</code> | <strong>Max Retries:</strong> {status.max_retries}</div>
              <div><strong>Linking Invitation Validity:</strong> <strong>{status.link_token_ttl_days || 90} days</strong> (single-use, Admin approval required)</div>
              <div>
                <strong>Recipients Summary:</strong>{' '}
                Approved: <strong>{status.recipient_counts?.APPROVED ?? 0}</strong> |{' '}
                Pending: <strong>{status.recipient_counts?.PENDING ?? 0}</strong> |{' '}
                Disabled/Revoked: <strong>{(status.recipient_counts?.DISABLED ?? 0) + (status.recipient_counts?.REJECTED ?? 0)}</strong>
              </div>
              <div>
                <strong>Bot Connection:</strong>{' '}
                {status.runtime?.connection_ok === true ? (
                  <span className="badge badge-ok">Connected (@{status.runtime.bot_username || 'bot'})</span>
                ) : status.runtime?.connection_ok === false ? (
                  <span className="badge badge-critical">Failed: {status.runtime.last_error}</span>
                ) : (
                  <span className="badge badge-unknown">Not tested yet</span>
                )}
              </div>
              <div>
                <strong>Last Successful API Call:</strong>{' '}
                {status.runtime?.last_success_at ? new Date(status.runtime.last_success_at).toLocaleString() : 'Never'}
              </div>
              {status.readiness_issues?.length > 0 && (
                <div className="banner-warn" style={{ marginTop: 6 }}>
                  <strong>Readiness Issues:</strong> {status.readiness_issues.join('; ')}
                </div>
              )}
              {isAdmin && (
                <div style={{ marginTop: 8 }}>
                  <button type="button" className="btn" onClick={handleTestConnection} disabled={testingConn}>
                    {testingConn ? 'Testing Bot API...' : 'Test Bot Connection (getMe)'}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Severity & Trigger Policy</h3>
            <span className="badge badge-info">Default: CRITICAL & HIGH</span>
          </div>
          <form onSubmit={handleSavePolicy} style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 13 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 14 }}>
              {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
                <label key={sev} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={(policyForm as any)[sev]}
                    onChange={(e) => setPolicyForm({ ...policyForm, [sev]: e.target.checked })}
                  />
                  <span>{sev}</span>
                </label>
              ))}
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={policyForm.notify_on_escalation}
                onChange={(e) => setPolicyForm({ ...policyForm, notify_on_escalation: e.target.checked })}
              />
              <span>Notify on escalation (e.g., Potential → Confirmed or KEV added)</span>
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={policyForm.notify_resolved}
                onChange={(e) => setPolicyForm({ ...policyForm, notify_resolved: e.target.checked })}
              />
              <span>Notify on resolved alerts (off by default)</span>
            </label>
            {isAdmin && (
              <div>
                <button className="btn-secondary" type="submit" disabled={savingPolicy}>
                  {savingPolicy ? 'Saving...' : 'Save Telegram Policy'}
                </button>
              </div>
            )}
          </form>
        </div>
      </div>

      {/* Section B: Account Linking & Recipient Management */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">B. Secure Telegram Account Linking & Recipient Approval</h3>
          {isAdmin && (
            <button type="button" className="btn-secondary" onClick={handleSyncStartUpdates}>
              Sync /start Updates from Bot
            </button>
          )}
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.2fr', gap: 18, marginBottom: 16 }}>
          <div style={{ border: '1px solid var(--border)', borderRadius: 8, padding: 12 }}>
            <h4 style={{ marginTop: 0 }}>Step 1: Generate Single-Use Link Token</h4>
            <p style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              Generate an expiring single-use verification token ({status?.link_token_ttl_days || 90}-day validity) tied to your authenticated account, send <code>/start &lt;token&gt;</code> to the Telegram bot, or submit your numeric Chat ID below.
            </p>
            <button className="btn" type="button" onClick={handleGenerateToken}>
              Generate Linking Token ({status?.link_token_ttl_days || 90} Days)
            </button>
            {generatedToken && (
              <div style={{ marginTop: 10, padding: 10, background: 'rgba(56,189,248,0.08)', borderRadius: 6, fontSize: 12 }}>
                <div><strong>Command:</strong> <code>{generatedToken.command_hint}</code></div>
                <div>
                  <strong>Validity:</strong> {generatedToken.ttl_days || 90} days |{' '}
                  <strong>Expires:</strong> {new Date(generatedToken.expires_at).toLocaleString()} ({new Date(generatedToken.expires_at).toUTCString()})
                </div>
                {generatedToken.bot_username && (
                  <div><strong>Bot:</strong> @{generatedToken.bot_username}</div>
                )}
              </div>
            )}
            {myRegistrations.length > 0 && (
              <div style={{ marginTop: 12, fontSize: 12 }}>
                <strong>Your Linked Chats:</strong>
                <ul style={{ margin: '4px 0 0 18px', padding: 0 }}>
                  {myRegistrations.map((mr) => (
                    <li key={mr.id}>
                      {mr.full_name} ({mr.masked_chat_id}) — <span className="badge badge-info">{mr.status}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <form onSubmit={handleRegisterChat} style={{ border: '1px solid var(--border)', borderRadius: 8, padding: 12 }}>
            <h4 style={{ marginTop: 0 }}>Step 2: Complete Linking Request (Enters PENDING Queue)</h4>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <div className="form-group">
                <label>Link Token</label>
                <input
                  required
                  value={linkTokenInput}
                  onChange={(e) => setLinkTokenInput(e.target.value)}
                  placeholder="LINK_..."
                />
              </div>
              <div className="form-group">
                <label>Telegram Chat ID (NOT a phone number)</label>
                <input
                  required
                  value={chatIdInput}
                  onChange={(e) => setChatIdInput(e.target.value)}
                  placeholder="Use /start Sync or numeric Chat ID"
                />
              </div>
              <div className="form-group">
                <label>Display Name (optional)</label>
                <input
                  value={fullNameInput}
                  onChange={(e) => setFullNameInput(e.target.value)}
                  placeholder="SecOps Analyst"
                />
              </div>
              <div className="form-group">
                <label>Minimum Priority</label>
                <select value={minPriorityInput} onChange={(e) => setMinPriorityInput(e.target.value)}>
                  <option value="P1">P1 (Critical Only)</option>
                  <option value="P2">P2 (Critical + High)</option>
                  <option value="P3">P3 (Critical + High + Medium)</option>
                  <option value="P4">P4 (All)</option>
                </select>
              </div>
            </div>
            <button className="btn" type="submit">Submit Link Registration</button>
          </form>
        </div>

        {isAdmin && (
          <>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
              <h4 style={{ margin: 0 }}>Registered Telegram Recipients ({recipients.length})</h4>
              <select value={recipientFilter} onChange={(e) => setRecipientFilter(e.target.value)}>
                <option value="">All Statuses</option>
                <option value="PENDING">PENDING</option>
                <option value="APPROVED">APPROVED</option>
                <option value="REJECTED">REJECTED</option>
                <option value="DISABLED">DISABLED</option>
              </select>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Masked Chat ID</th>
                    <th>Min Priority</th>
                    <th>Status</th>
                    <th>Approved By</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {recipients.length === 0 ? (
                    <tr><td colSpan={6} style={{ color: 'var(--text-secondary)' }}>No Telegram recipients registered yet.</td></tr>
                  ) : (
                    recipients.map((r) => (
                      <tr key={r.id}>
                        <td>
                          <strong>{r.full_name}</strong>
                          <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{r.role_title}</div>
                        </td>
                        <td><code>{r.masked_chat_id}</code></td>
                        <td>{r.min_priority}</td>
                        <td>
                          <span className={`badge ${r.status === 'APPROVED' && r.is_active ? 'badge-ok' : r.status === 'PENDING' ? 'badge-info' : 'badge-critical'}`}>
                            {r.status}
                          </span>
                        </td>
                        <td style={{ fontSize: 12 }}>{r.approved_by || '—'}</td>
                        <td className="controls">
                          {r.status !== 'APPROVED' && r.status !== 'DISABLED' && (
                            <button type="button" className="btn" onClick={() => handleRecipientAction(r.id, 'approve')}>Approve</button>
                          )}
                          {r.status === 'PENDING' && (
                            <button type="button" className="btn-secondary" onClick={() => handleRecipientAction(r.id, 'reject')}>Reject</button>
                          )}
                          {r.status === 'APPROVED' && r.is_active && (
                            <button type="button" className="btn-secondary" onClick={() => handleRecipientAction(r.id, 'disable')}>Disable</button>
                          )}
                          {r.status === 'DISABLED' && (
                            <button type="button" className="btn" onClick={() => handleRecipientAction(r.id, 'enable')}>Re-enable</button>
                          )}
                          {r.status !== 'DISABLED' && r.status !== 'REJECTED' && (
                            <button type="button" className="btn-secondary" onClick={() => handleRecipientAction(r.id, 'revoke')}>Revoke</button>
                          )}
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ color: '#ef4444', borderColor: 'rgba(239, 68, 68, 0.4)' }}
                            onClick={() => handleRemoveRecipient(r)}
                          >
                            Remove
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
        {linkTokens.length > 0 && (
          <div style={{ marginTop: 18 }}>
            <h4 style={{ margin: '0 0 8px 0' }}>Linking Invitations ({linkTokens.length})</h4>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>User</th><th>Token Prefix</th><th>Status</th><th>Created</th><th>Expires At</th><th>Action</th></tr>
                </thead>
                <tbody>
                  {linkTokens.slice(0, 10).map((t) => (
                    <tr key={t.id}>
                      <td>{t.username}</td>
                      <td><code>{t.token_prefix}...</code></td>
                      <td>
                        <span className={`badge ${t.status === 'ACTIVE' ? 'badge-ok' : t.status === 'USED' ? 'badge-info' : 'badge-critical'}`}>
                          {t.status}
                        </span>
                      </td>
                      <td style={{ fontSize: 12 }}>{new Date(t.created_at).toLocaleString()}</td>
                      <td style={{ fontSize: 12 }}>{new Date(t.expires_at).toLocaleString()}</td>
                      <td>
                        {isAdmin && t.status === 'ACTIVE' && (
                          <button type="button" className="btn-secondary" onClick={() => handleRevokeLinkToken(t.id)}>Revoke Token</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Section C: Send Test Notification */}
      {isAdmin && (
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">C. Send Static Simulation Test Alert — Telegram (Admin Only)</h3>
            {status?.last_test && (
              <span className={`badge ${status.last_test.status === 'ACCEPTED' ? 'badge-ok' : 'badge-critical'}`}>
                Last Test: {status.last_test.status} ({new Date(status.last_test.timestamp).toLocaleString()})
              </span>
            )}
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 0 }}>
            Sends a static simulation message only. Never creates a fake CVE finding or modifies vulnerability statistics.
          </p>
          <form onSubmit={handleSendTest} style={{ display: 'flex', alignItems: 'flex-end', gap: 12, flexWrap: 'wrap' }}>
            <div className="form-group" style={{ minWidth: 280, marginBottom: 0 }}>
              <label>Approved Active Recipient</label>
              <select
                required
                value={selectedRecipientId}
                onChange={(e) => setSelectedRecipientId(e.target.value)}
              >
                <option value="">-- Select Approved Recipient --</option>
                {approvedRecipients.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.full_name} ({r.masked_chat_id})
                  </option>
                ))}
              </select>
            </div>
            <button className="btn" type="submit" disabled={sendingTest || !selectedRecipientId}>
              {sendingTest ? 'Sending Test Alert...' : 'Send Telegram Test Alert'}
            </button>
          </form>
          {status?.last_test?.error_message && (
            <div className="banner-warn" style={{ marginTop: 10 }}>
              Last test error: {status.last_test.error_message}
            </div>
          )}
        </div>
      )}

      {/* Section D: Notification History */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">D. Telegram Notification Delivery History ({history.length})</h3>
          <div className="controls">
            <select value={historyFilter} onChange={(e) => setHistoryFilter(e.target.value)}>
              <option value="">All Statuses</option>
              <option value="ACCEPTED">ACCEPTED</option>
              <option value="RETRY_PENDING">RETRY_PENDING</option>
              <option value="FAILED">FAILED</option>
              <option value="PENDING">PENDING</option>
            </select>
            {isAdmin && (
              <button type="button" className="btn-secondary" onClick={handleRetryFailed} disabled={retrying}>
                {retrying ? 'Retrying...' : 'Retry Pending Deliveries'}
              </button>
            )}
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Notification ID</th>
                <th>Type</th>
                <th>CVE / Technology</th>
                <th>Severity</th>
                <th>Recipient</th>
                <th>Created</th>
                <th>Status</th>
                <th>Provider Response</th>
                <th>Error</th>
              </tr>
            </thead>
            <tbody>
              {history.length === 0 ? (
                <tr><td colSpan={9} style={{ color: 'var(--text-secondary)' }}>No Telegram deliveries recorded yet.</td></tr>
              ) : (
                history.map((h) => (
                  <tr key={h.id}>
                    <td><code>{h.notification_id || h.test_ref || `NTF-${h.id}`}</code></td>
                    <td>
                      <span className={`badge ${h.is_test ? 'badge-unknown' : 'badge-high'}`}>
                        {h.notification_type || (h.is_test ? 'TEST_ALERT' : 'REAL_ALERT')}
                      </span>
                    </td>
                    <td>
                      <div><code>{h.cve_id || (h.is_test ? 'STATIC SIMULATION' : '—')}</code></div>
                      {h.technology_name && <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{h.technology_name}</div>}
                    </td>
                    <td>{h.severity_label}</td>
                    <td>{h.recipient_name} ({h.masked_chat_id})</td>
                    <td style={{ fontSize: 12 }}>{new Date(h.sent_at || h.created_at).toLocaleString()}</td>
                    <td>
                      <span className={`badge ${h.status === 'ACCEPTED' ? 'badge-ok' : h.status === 'RETRY_PENDING' ? 'badge-info' : 'badge-critical'}`}>
                        {h.status}
                      </span>
                    </td>
                    <td style={{ fontSize: 12 }}>{h.provider_response || h.provider_message_id || '—'}</td>
                    <td style={{ fontSize: 12, color: '#fca5a5', maxWidth: 260 }}>{h.error_message || '—'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
      <ConfirmDialog dialog={confirmDlg} busy={confirmBusy} onCancel={() => setConfirmDlg(null)} />
    </div>
  );
};

