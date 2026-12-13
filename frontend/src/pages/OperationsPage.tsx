import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch, downloadCsv, hasPermission } from '../api/client';
import { ConfirmDialog, ConfirmDialogState } from '../components/ConfirmDialog';

interface Props {
  mode: 'monitoring' | 'sources' | 'reports' | 'recipients' | 'settings' | 'audit';
}

export const OperationsPage: React.FC<Props> = ({ mode }) => {
  const [confirmDlg, setConfirmDlg] = useState<ConfirmDialogState | null>(null);
  const [jobsData, setJobsData] = useState<any>({ scheduler: {}, jobs: [] });
  const [sources, setSources] = useState<any[]>([]);
  const [recipients, setRecipients] = useState<any[]>([]);
  const [osProfiles, setOsProfiles] = useState<any[]>([]);
  const [runtime, setRuntime] = useState<any>(null);
  const [appSettings, setAppSettings] = useState<any[]>([]);
  const [reportTypes, setReportTypes] = useState<any[]>([]);
  const [logs, setLogs] = useState<any[]>([]);
  const [fullName, setFullName] = useState('');
  const [roleTitle, setRoleTitle] = useState('Security Analyst');
  const [phone, setPhone] = useState('');
  const [minPrio, setMinPrio] = useState('P2');
  const [statusMsg, setStatusMsg] = useState('');
  const [testingId, setTestingId] = useState<number | null>(null);
  const [verifyingMeta, setVerifyingMeta] = useState(false);
  const [metaVerifyResult, setMetaVerifyResult] = useState<any>(null);
  const [syncing, setSyncing] = useState(false);

  const load = useCallback(async () => {
    try {
      if (mode === 'monitoring') setJobsData(await apiFetch('/monitoring/jobs'));
      if (mode === 'sources') setSources(await apiFetch('/monitoring/sources'));
      if (mode === 'reports') setReportTypes(await apiFetch('/reports/types'));
      if (mode === 'recipients') {
        const [recList, rt] = await Promise.all([
          apiFetch('/settings/recipients'),
          apiFetch('/settings/runtime-status'),
        ]);
        setRecipients(recList);
        setRuntime(rt);
      }
      if (mode === 'settings') {
        const [osList, rt, cfg] = await Promise.all([
          hasPermission('inventory.view') ? apiFetch('/inventory/os') : Promise.resolve([]),
          hasPermission('notifications.view') ? apiFetch('/settings/runtime-status') : Promise.resolve(null),
          apiFetch('/settings/app'),
        ]);
        setOsProfiles(osList);
        setRuntime(rt);
        setAppSettings(cfg);
      }
      if (mode === 'audit') setLogs(await apiFetch('/audit-logs'));
    } catch (err: any) {
      setStatusMsg(err.message || 'Failed to load data.');
    }
  }, [mode]);

  useEffect(() => {
    let active = true;
    void Promise.resolve().then(() => {
      if (active) return load();
    });
    return () => {
      active = false;
    };
  }, [load]);

  const handleManualSync = async () => {
    setSyncing(true);
    setStatusMsg('');
    try {
      const res = await apiFetch('/monitoring/sync-now', { method: 'POST' });
      setStatusMsg(`Sync job ${res.job_uid} finished with status ${res.status} (CVEs fetched: ${res.cves_fetched}).`);
      load();
    } catch (e: any) {
      setStatusMsg(e.message);
    } finally {
      setSyncing(false);
    }
  };

  const toggleSource = async (name: string, enabled: boolean) => {
    setStatusMsg('');
    try {
      await apiFetch(`/monitoring/sources/${name}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !enabled }),
      });
      load();
    } catch (e: any) {
      setStatusMsg(e.message);
    }
  };

  const addRecipient = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg('');
    try {
      await apiFetch('/settings/recipients', {
        method: 'POST',
        body: JSON.stringify({
          full_name: fullName,
          role_title: roleTitle,
          whatsapp_number_e164: phone,
          min_priority: minPrio,
        }),
      });
      setFullName('');
      setPhone('');
      setStatusMsg('Recipient added to authorized allowlist.');
      load();
    } catch (err: any) {
      setStatusMsg(err.message);
    }
  };

  const toggleRecipient = async (r: any) => {
    setStatusMsg('');
    try {
      await apiFetch(`/settings/recipients/${r.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ is_allowlisted: !r.is_allowlisted }),
      });
      load();
    } catch (err: any) {
      setStatusMsg(err.message);
    }
  };

  const changeRecipientPriority = async (r: any, newPrio: string) => {
    setStatusMsg('');
    try {
      await apiFetch(`/settings/recipients/${r.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ min_priority: newPrio }),
      });
      setStatusMsg(`Updated ${r.full_name} alert severity preference to ${newPrio}.`);
      load();
    } catch (err: any) {
      setStatusMsg(err.message);
    }
  };

  const sendTestMessage = (r: any, simulateFailure: boolean = false) => {
    const isLive = runtime?.whatsapp_mode === 'live';
    const runSend = async () => {
      setStatusMsg('');
      setTestingId(r.id);
      try {
        const res = await apiFetch(`/settings/recipients/${r.id}/send-test`, {
          method: 'POST',
          body: JSON.stringify({ simulate_failure: simulateFailure, confirm_live: isLive }),
        });
        const idInfo = res.provider_message_id ? ` | Meta ID: ${res.provider_message_id}` : '';
        setStatusMsg(`${res.message || `Status: ${res.delivery_status}`}${idInfo}`);
        setConfirmDlg(null);
      } catch (err: any) {
        setStatusMsg(`Test notification error: ${err.message}`);
        setConfirmDlg(null);
      } finally {
        setTestingId(null);
      }
    };
    if (simulateFailure) {
      void runSend();
      return;
    }
    const promptMsg = isLive
      ? `CONFIRM LIVE WHATSAPP TEST:\nRecipient: ${r.full_name} (${r.whatsapp_number_masked})\nMode: LIVE (Meta Cloud API)\n\nSend a real WhatsApp test message to this authorized recipient?`
      : `Send simulated mock test message to ${r.full_name} (${r.whatsapp_number_masked})?`;
    setConfirmDlg({
      title: isLive ? 'Confirm LIVE WhatsApp Test' : 'Send Mock WhatsApp Test',
      message: promptMsg,
      confirmLabel: isLive ? 'Send Live Test' : 'Send Mock Test',
      danger: isLive,
      onConfirm: runSend,
    });
  };

  const removeRecipient = async (id: number) => {
    setStatusMsg('');
    try {
      await apiFetch(`/settings/recipients/${id}`, { method: 'DELETE' });
      load();
    } catch (err: any) {
      setStatusMsg(err.message);
    }
  };

  if (mode === 'monitoring') {
    return (
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">5-Minute Monitoring Scheduler & Job History</h3>
          {hasPermission('cve.manage') && (
            <button type="button" className="btn" onClick={handleManualSync} disabled={syncing}>
              {syncing ? 'Running Sync...' : 'Trigger Manual Sync'}
            </button>
          )}
        </div>
        <p style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
          Scheduler: <strong>{jobsData.scheduler?.running ? 'RUNNING' : 'STOPPED'}</strong> | Interval:{' '}
          <strong>{jobsData.scheduler?.interval_minutes} min</strong> | Next Run:{' '}
          <strong>{jobsData.scheduler?.next_run_utc || 'N/A'}</strong>
        </p>
        {statusMsg && <div className="banner-warn">{statusMsg}</div>}
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Job UID</th><th>Trigger</th><th>Status</th><th>CVEs</th><th>Evaluated</th><th>Alerts</th><th>Sent</th><th>Started</th></tr>
            </thead>
            <tbody>
              {jobsData.jobs?.length === 0 ? (
                <tr><td colSpan={8} style={{ color: 'var(--text-secondary)' }}>No sync jobs executed yet.</td></tr>
              ) : jobsData.jobs?.map((j: any) => (
                <tr key={j.job_uid}>
                  <td>{j.job_uid}</td>
                  <td>{j.trigger_type}</td>
                  <td><span className={`badge ${j.status === 'COMPLETED' ? 'badge-ok' : j.status === 'PARTIAL' ? 'badge-medium' : 'badge-critical'}`}>{j.status}</span></td>
                  <td>{j.cves_fetched}</td>
                  <td>{j.matches_evaluated}</td>
                  <td>{j.alerts_generated}</td>
                  <td>{j.notifications_sent}</td>
                  <td>{new Date(j.started_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  if (mode === 'sources') {
    return (
      <div className="panel">
        <div className="panel-header"><h3 className="panel-title">Vulnerability Intelligence Sources</h3></div>
        {statusMsg && <div className="banner-warn">{statusMsg}</div>}
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Source</th><th>Status</th><th>Backfill</th><th>Retrieved / New / Upd / Fail</th><th>Last Sync & Next</th><th>Last Error</th><th>Control</th></tr>
            </thead>
            <tbody>
              {sources.map((s) => (
                <tr key={s.name}>
                  <td><strong>{s.display_name}</strong><div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{s.base_url}</div></td>
                  <td><span className={`badge ${s.status === 'HEALTHY' ? 'badge-ok' : s.status === 'DEGRADED' ? 'badge-medium' : s.status === 'ERROR' ? 'badge-critical' : 'badge-info'}`}>{s.status}</span></td>
                  <td style={{ fontSize: 12 }}>{s.backfill_status || 'N/A'}</td>
                  <td style={{ fontSize: 12 }}>{s.retrieved_count ?? s.records_collected} / {s.inserted_count ?? 0} / {s.updated_count ?? 0} / {s.failed_count ?? 0}</td>
                  <td style={{ fontSize: 11 }}>
                    <div>{s.last_successful_sync ? new Date(s.last_successful_sync).toLocaleString() : 'Never'}</div>
                    <div style={{ color: 'var(--text-muted)' }}>Next: {s.next_sync_at ? new Date(s.next_sync_at).toLocaleTimeString() : 'Auto'}</div>
                  </td>
                  <td style={{ fontSize: 11, maxWidth: 180, color: s.last_error ? 'var(--p1)' : 'var(--text-muted)' }}>{s.last_error ? s.last_error.slice(0, 80) : 'None'}</td>
                  <td>
                    {hasPermission('cve.manage') && (
                      <button type="button" className="btn-secondary" onClick={() => toggleSource(s.name, s.enabled)}>
                        {s.enabled ? 'Disable' : 'Enable'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  if (mode === 'reports') {
    return (
      <div className="panel">
        <div className="panel-header"><h3 className="panel-title">Executive & Compliance Reports (PDF, Excel, CSV)</h3></div>
        <p style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
          All reports include UTC generation timestamps, source attribution, and audit logging. Access-controlled by RBAC.
        </p>
        {statusMsg && <div className="banner-warn">{statusMsg}</div>}
        <div className="table-wrap">
          <table>
            <thead><tr><th>Report</th><th>CSV</th><th>Excel (.xlsx)</th><th>PDF</th></tr></thead>
            <tbody>
              {reportTypes.map((rt) => (
                <tr key={rt.id}>
                  <td><strong>{rt.label}</strong></td>
                  <td>
                    <button type="button" className="btn-secondary" onClick={() => downloadCsv(`/reports/download?report_type=${rt.id}&fmt=csv`, `${rt.id}.csv`).catch((err: any) => setStatusMsg(err.message || 'CSV export failed.'))}>
                      CSV
                    </button>
                  </td>
                  <td>
                    <button type="button" className="btn-secondary" onClick={() => downloadCsv(`/reports/download?report_type=${rt.id}&fmt=xlsx`, `${rt.id}.xlsx`).catch((err: any) => setStatusMsg(err.message || 'Excel export failed.'))}>
                      Excel
                    </button>
                  </td>
                  <td>
                    <button type="button" className="btn-secondary" onClick={() => downloadCsv(`/reports/download?report_type=${rt.id}&fmt=pdf`, `${rt.id}.pdf`).catch((err: any) => setStatusMsg(err.message || 'PDF export failed.'))}>
                      PDF
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  if (mode === 'recipients') {
    const isLive = runtime?.whatsapp_mode === 'live';
    return (
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Authorized WhatsApp Recipient Allowlist</h3>
          <span className={`badge ${isLive ? 'badge-critical' : 'badge-unknown'}`}>
            Mode: {(runtime?.whatsapp_mode || 'mock').toUpperCase()} {isLive ? '(Live Authorized: ' + String(runtime?.whatsapp_live_authorized) + ')' : '(Simulated — No Real Messages Sent)'}
          </span>
        </div>
        <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 0 }}>
          Enter numbers in international E.164 format (for India, use <code>+91</code> followed by 10 digits, e.g., <code>+919876543210</code>).
        </p>
        {!isLive && (
          <div className="banner-warn">
            <strong>Currently in MOCK mode:</strong> Clicking <em>Send Test WhatsApp Message</em> records a simulated <code>MOCK / NOT SENT</code> entry in <strong>9. WhatsApp History</strong> and does not send a real phone message. To enable real phone alerts, add your Meta Cloud API credentials and set <code>WHATSAPP_MODE=live</code> + <code>WHATSAPP_LIVE_AUTHORIZED=true</code> in <code>.env</code>, then restart the backend.
          </div>
        )}
        {isLive && runtime?.live_readiness_issues?.length > 0 && (
          <div className="banner-warn">
            <strong>Live Delivery Blocked:</strong> {runtime.live_readiness_issues.join(' | ')}
          </div>
        )}
        {statusMsg && <div className="banner-warn">{statusMsg}</div>}
        <form onSubmit={addRecipient} className="controls" style={{ marginBottom: 14 }}>
          <input required placeholder="Full Name" value={fullName} onChange={(e) => setFullName(e.target.value)} />
          <input placeholder="Role (e.g. Security Lead)" value={roleTitle} onChange={(e) => setRoleTitle(e.target.value)} />
          <input required placeholder="+919876543210" value={phone} onChange={(e) => setPhone(e.target.value)} />
          <select value={minPrio} onChange={(e) => setMinPrio(e.target.value)}>
            <option value="P1">P1 - Critical Only</option>
            <option value="P2">P2 - High & Critical</option>
            <option value="P3">P3 - Medium & Above</option>
            <option value="P4">P4 - Low & All</option>
          </select>
          <button className="btn" type="submit">Add Allowlisted Recipient</button>
        </form>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Role</th><th>Masked Number</th><th>Severity Preference</th><th>Status</th><th>Created Date</th><th>Actions</th></tr></thead>
            <tbody>
              {recipients.length === 0 ? (
                <tr><td colSpan={7} style={{ color: 'var(--text-secondary)' }}>No recipients configured yet. Add your first authorized WhatsApp number above.</td></tr>
              ) : recipients.map((r) => (
                <tr key={r.id}>
                  <td><strong>{r.full_name}</strong></td>
                  <td>{r.role_title}</td>
                  <td><code>{r.whatsapp_number_masked}</code></td>
                  <td>
                    <select value={r.min_priority} onChange={(e) => changeRecipientPriority(r, e.target.value)}>
                      <option value="P1">P1 (Critical)</option>
                      <option value="P2">P2 (High+)</option>
                      <option value="P3">P3 (Medium+)</option>
                      <option value="P4">P4 (Low+)</option>
                    </select>
                  </td>
                  <td><span className={`badge ${r.is_allowlisted ? 'badge-ok' : 'badge-unknown'}`}>{r.is_allowlisted ? 'ENABLED' : 'DISABLED'}</span></td>
                  <td style={{ fontSize: 12 }}>{r.created_at ? new Date(r.created_at).toLocaleString() : 'N/A'}</td>
                  <td className="controls">
                    <button
                      type="button"
                      className="btn"
                      disabled={!r.is_allowlisted || testingId === r.id}
                      onClick={() => sendTestMessage(r, false)}
                      title={r.is_allowlisted ? 'Send a test notification' : 'Enable recipient first'}
                    >
                      {testingId === r.id ? 'Sending...' : 'Send Test WhatsApp Message'}
                    </button>
                    {!isLive && (
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={!r.is_allowlisted || testingId === r.id}
                        onClick={() => sendTestMessage(r, true)}
                        title="Simulates a failed delivery for testing error logs"
                      >
                        Test Failure (Mock)
                      </button>
                    )}
                    <button type="button" className="btn-secondary" onClick={() => toggleRecipient(r)}>{r.is_allowlisted ? 'Disable' : 'Enable'}</button>
                    <button type="button" className="btn-secondary" onClick={() => removeRecipient(r.id)}>Remove</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <ConfirmDialog dialog={confirmDlg} busy={testingId !== null} onCancel={() => setConfirmDlg(null)} />
      </div>
    );
  }

  const verifyMetaConfig = async () => {
    setVerifyingMeta(true);
    setStatusMsg('');
    try {
      const res = await apiFetch('/settings/whatsapp/verify-meta', { method: 'POST' });
      setMetaVerifyResult(res);
    } catch (err: any) {
      setStatusMsg(`Meta verification error: ${err.message}`);
    } finally {
      setVerifyingMeta(false);
    }
  };

  if (mode === 'settings') {
    return (
      <div>
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">WhatsApp Business Cloud API & Live Integration Status</h3>
            <div className="controls">
              <button type="button" className="btn-secondary" onClick={verifyMetaConfig} disabled={verifyingMeta}>
                {verifyingMeta ? 'Verifying Meta...' : 'Verify Meta Config & Template'}
              </button>
              {runtime && (
                <span className={`badge ${runtime.live_readiness_status === 'READY' ? 'badge-ok' : 'badge-critical'}`}>
                  Live Readiness: {runtime.live_readiness_status}
                </span>
              )}
            </div>
          </div>
          {statusMsg && <div className="banner-warn">{statusMsg}</div>}
          {metaVerifyResult && (
            <div className="banner-warn">
              <strong>Meta Verification ({metaVerifyResult.api_version}):</strong>{' '}
              Sender Verified: {String(metaVerifyResult.sender_verified)} | Template Verified: {String(metaVerifyResult.template_verified)}
              {metaVerifyResult.api_version_warning && <div>Note: {metaVerifyResult.api_version_warning}</div>}
              {metaVerifyResult.blockers?.length > 0 && (
                <div>Blockers: {metaVerifyResult.blockers.join(' | ')}</div>
              )}
            </div>
          )}
          {runtime && (
            <>
              {runtime.live_readiness_issues?.length > 0 && (
                <div className="banner-warn">
                  <strong>Live Delivery Blocked / Missing Items:</strong> {runtime.live_readiness_issues.join(' | ')}
                </div>
              )}
              <div className="grid-cards" style={{ marginBottom: 0 }}>
                <div className="card">
                  <div className="metric-label">WhatsApp Mode</div>
                  <div className="metric-val" style={{ fontSize: 18 }}>{runtime.whatsapp_mode.toUpperCase()}</div>
                  <div className="metric-sub">Live Authorized: {String(runtime.whatsapp_live_authorized)}</div>
                </div>
                <div className="card">
                  <div className="metric-label">Meta API Credentials</div>
                  <div className="metric-val" style={{ fontSize: 18 }}>{runtime.whatsapp_credentials_configured ? 'CONFIGURED' : 'MISSING'}</div>
                  <div className="metric-sub">Sender ID: {runtime.whatsapp_sender_id_masked} | WABA: {String(runtime.whatsapp_business_account_configured)}</div>
                </div>
                <div className="card">
                  <div className="metric-label">Message Template</div>
                  <div className="metric-val" style={{ fontSize: 18 }}>{runtime.whatsapp_template_name}</div>
                  <div className="metric-sub">Approved: {String(runtime.whatsapp_template_approved)} ({runtime.whatsapp_template_lang})</div>
                </div>
                <div className="card">
                  <div className="metric-label">Webhook & Allowlist</div>
                  <div className="metric-val" style={{ fontSize: 18 }}>Webhooks: {runtime.whatsapp_webhook_configured ? 'CONFIGURED' : 'MISSING'}</div>
                  <div className="metric-sub">Enabled Recipients: {runtime.allowlisted_enabled_recipients} | Cooldown: {runtime.whatsapp_cooldown_minutes}m</div>
                </div>
              </div>
            </>
          )}
        </div>

        <div className="panel">
          <div className="panel-header"><h3 className="panel-title">Application Policy Settings</h3></div>
          <table>
            <thead><tr><th>Key</th><th>Configuration</th><th>Updated By</th></tr></thead>
            <tbody>
              {appSettings.map((s) => (
                <tr key={s.key}>
                  <td><strong>{s.key}</strong></td>
                  <td><code style={{ fontSize: 12 }}>{JSON.stringify(s.value_json)}</code></td>
                  <td>{s.updated_by}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="panel">
          <div className="panel-header"><h3 className="panel-title">Operating System Identification Profiles</h3></div>
          <table>
            <thead><tr><th>Distribution</th><th>Version / Codename</th><th>Pkg Manager</th><th>Verification Status</th></tr></thead>
            <tbody>
              {osProfiles.map((o) => (
                <tr key={o.id}>
                  <td>{o.distribution_name}</td>
                  <td>{o.distribution_version} ({o.release_codename})</td>
                  <td>{o.package_manager}</td>
                  <td><span className={`badge ${o.verification_status === 'VERIFIED_HOST' ? 'badge-ok' : 'badge-unknown'}`}>{o.verification_status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  return (
    <div className="panel">
      <div className="panel-header"><h3 className="panel-title">Security Audit Logs</h3></div>
      {statusMsg && <div className="banner-warn">{statusMsg}</div>}
      <div className="table-wrap">
        <table>
          <thead><tr><th>Timestamp</th><th>Actor</th><th>Role</th><th>Action</th><th>Resource</th><th>Outcome</th></tr></thead>
          <tbody>
            {logs.map((l) => (
              <tr key={l.id}>
                <td>{new Date(l.created_at).toLocaleString()}</td>
                <td>{l.actor_username}</td>
                <td>{l.actor_role}</td>
                <td><strong>{l.action}</strong></td>
                <td>{l.resource_type} {l.resource_id ? `(${l.resource_id})` : ''}</td>
                <td><span className={`badge ${l.outcome === 'SUCCESS' ? 'badge-ok' : 'badge-critical'}`}>{l.outcome}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
