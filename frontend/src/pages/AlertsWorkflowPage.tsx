import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch, hasPermission } from '../api/client';
import { ConfirmDialog, ConfirmDialogState } from '../components/ConfirmDialog';
import {
  provenanceBadgeClass,
  provenanceLabel,
  summarizeConflictingMetrics,
} from '../utils/cvssProvenance';

interface Props {
  initialAlertUid?: string | null;
}

export const AlertsWorkflowPage: React.FC<Props> = ({ initialAlertUid }) => {
  const isAdmin = hasPermission('notifications.manage');
  const canViewNotifs = hasPermission('notifications.view');
  const canInvestigate = hasPermission('findings.investigate');
  const [confirmDlg, setConfirmDlg] = useState<ConfirmDialogState | null>(null);

  const [alerts, setAlerts] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');
  const [priorityFilter, setPriorityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [selectedUid, setSelectedUid] = useState<string>('');
  const [detail, setDetail] = useState<any | null>(null);
  const [action, setAction] = useState('ACKNOWLEDGE');
  const [notes, setNotes] = useState('');
  const [verifiedVer, setVerifiedVer] = useState('');
  const [disposition, setDisposition] = useState('');
  const [msg, setMsg] = useState('');
  const [runtime, setRuntime] = useState<any>(null);
  const [sendingUid, setSendingUid] = useState<string>('');

  const load = useCallback(async () => {
    try {
      const p = new URLSearchParams({ page_size: '60' });
      if (appliedSearch) p.set('search', appliedSearch);
      if (priorityFilter) p.set('priority', priorityFilter);
      if (statusFilter) p.set('status', statusFilter);

      const [res, rt] = await Promise.all([
        apiFetch(`/alerts?${p.toString()}`),
        canViewNotifs ? apiFetch('/settings/runtime-status') : Promise.resolve(null),
      ]);
      setAlerts(res.items);
      setTotal(res.total);
      setRuntime(rt);
    } catch (e: any) {
      setMsg(e.message || 'Failed to load alerts.');
    }
  }, [appliedSearch, canViewNotifs, priorityFilter, statusFilter]);

  const openDetail = useCallback(async (uid: string) => {
    setSelectedUid(uid);
    try {
      const d = await apiFetch(`/alerts/${uid}`);
      setDetail(d);
    } catch (e: any) {
      setMsg(e.message || 'Failed to load alert details.');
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

  useEffect(() => {
    if (!initialAlertUid) return;
    let active = true;
    void Promise.resolve().then(() => {
      if (active) return openDetail(initialAlertUid);
    });
    return () => {
      active = false;
    };
  }, [initialAlertUid, openDetail]);

  const sendAlertViaTelegram = (a: any) => {
    setConfirmDlg({
      title: 'Dispatch Telegram Alert',
      message: `Send Telegram alert for ${a.cve_id} (${a.priority_level}) to all approved active recipients?`,
      confirmLabel: 'Send Telegram Alert',
      onConfirm: async () => {
        setMsg('');
        setSendingUid(a.alert_uid);
        try {
          const res = await apiFetch(`/alerts/${a.alert_uid}/send-telegram`, { method: 'POST' });
          const summary = (res.deliveries || []).map((d: any) => `${d.recipient}: ${d.status}`).join(', ');
          setMsg(`Alert ${a.alert_uid} dispatched to Telegram: ${summary}`);
          setConfirmDlg(null);
          load();
        } catch (err: any) {
          setMsg(`Telegram dispatch failed: ${err.message}`);
          setConfirmDlg(null);
        } finally {
          setSendingUid('');
        }
      },
    });
  };

  const sendAlertViaPush = (a: any) => {
    setConfirmDlg({
      title: 'Dispatch Browser Push Alert',
      message: `Send Browser Push alert for ${a.cve_id} (${a.priority_level}) to active subscribers?`,
      confirmLabel: 'Send Push Alert',
      onConfirm: async () => {
        setMsg('');
        setSendingUid(a.alert_uid);
        try {
          const res = await apiFetch(`/alerts/${a.alert_uid}/send-push`, { method: 'POST' });
          setMsg(`Alert ${a.alert_uid} Browser Push dispatched: sent=${res.push_sent}, failed=${res.push_failed}, expired=${res.push_expired}`);
          setConfirmDlg(null);
          load();
        } catch (err: any) {
          setMsg(`Browser Push dispatch failed: ${err.message}`);
          setConfirmDlg(null);
        } finally {
          setSendingUid('');
        }
      },
    });
  };

  const sendAlertViaWhatsApp = (a: any) => {
    const isLive = runtime?.whatsapp_mode === 'live';
    const promptMsg = isLive
      ? `CONFIRM LIVE WHATSAPP ALERT:\nSend ${a.cve_id} (${a.priority_level}) for '${a.technology_name}' to allowlisted recipients?`
      : `Send simulated MOCK WhatsApp alert for ${a.cve_id} (${a.priority_level}) to allowlisted recipients?`;
    setConfirmDlg({
      title: isLive ? 'Confirm LIVE WhatsApp Alert' : 'Send Simulated WhatsApp Alert',
      message: promptMsg,
      confirmLabel: isLive ? 'Send Live WhatsApp' : 'Send Mock Alert',
      danger: isLive,
      onConfirm: async () => {
        setMsg('');
        setSendingUid(a.alert_uid);
        try {
          const res = await apiFetch(`/alerts/${a.alert_uid}/send-whatsapp?confirm_live=${isLive}`, { method: 'POST' });
          const summary = (res.deliveries || []).map((d: any) => `${d.recipient}: ${d.status}`).join(', ');
          setMsg(`Alert ${a.alert_uid} WhatsApp (${res.mode.toUpperCase()}): ${summary}`);
          setConfirmDlg(null);
        } catch (err: any) {
          setMsg(`WhatsApp dispatch failed: ${err.message}`);
          setConfirmDlg(null);
        } finally {
          setSendingUid('');
        }
      },
    });
  };

  const submitInvestigation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedUid) return;
    setMsg('');
    try {
      await apiFetch(`/alerts/${selectedUid}/investigate`, {
        method: 'POST',
        body: JSON.stringify({
          action,
          notes,
          verified_version: verifiedVer || null,
          disposition: disposition || null,
        }),
      });
      setMsg('Investigation update recorded.');
      setNotes('');
      setVerifiedVer('');
      openDetail(selectedUid);
      load();
    } catch (err: any) {
      setMsg(err.message);
    }
  };

  const statusBadge = (s: string) => {
    if (s === 'ACCEPTED') return 'badge-ok';
    if (s === 'RETRY_PENDING') return 'badge-info';
    if (s === 'FAILED') return 'badge-critical';
    return 'badge-unknown';
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: detail ? '1.35fr 1fr' : '1fr', gap: 18 }}>
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Security Alert Management ({total.toLocaleString()})</h3>
          <div className="controls">
            <input
              placeholder="Search Alert ID, CVE, package..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  if (appliedSearch === search) load();
                  else setAppliedSearch(search);
                }
              }}
            />
            <select value={priorityFilter} onChange={(e) => setPriorityFilter(e.target.value)}>
              <option value="">All Priorities</option>
              <option value="P1">P1 (Critical)</option>
              <option value="P2">P2 (High)</option>
              <option value="P3">P3 (Medium)</option>
            </select>
            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="">All Statuses</option>
              <option value="OPEN">OPEN</option>
              <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="RESOLVED">RESOLVED</option>
              <option value="REOPENED">REOPENED</option>
            </select>
            <button type="button" className="btn-secondary" onClick={load}>Filter</button>
          </div>
        </div>

        {msg && !detail && <div className="banner-warn">{msg}</div>}

        {alerts.length === 0 ? (
          <p style={{ color: 'var(--text-secondary)' }}>No matching alerts found.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Alert / Finding</th>
                  <th>Priority</th>
                  <th>CVE & Package</th>
                  <th>Status</th>
                  <th>Telegram</th>
                  <th>Browser Push</th>
                  <th>Recipients / Retry</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.alert_uid}>
                    <td>
                      <strong>{a.alert_uid}</strong>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{a.finding_ref}</div>
                    </td>
                    <td><span className={`badge badge-${a.priority_level.toLowerCase()}`}>{a.priority_level}</span></td>
                    <td>
                      <div><strong>{a.cve_id}</strong> {a.is_kev && <span className="badge badge-critical">KEV</span>}</div>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        {a.technology_name}
                        {a.cvss_score != null && ` · CVSS ${a.cvss_score}${a.cvss_version ? ` (v${a.cvss_version})` : ''}`}
                        {a.cvss_provenance?.overall_status && (
                          <span
                            className={`badge ${provenanceBadgeClass(a.cvss_provenance.overall_status)}`}
                            style={{ marginLeft: 4, fontSize: 10 }}
                          >
                            {a.cvss_provenance.overall_status}
                          </span>
                        )}
                        {a.cvss_provenance?.has_conflict && (
                          <span className="badge badge-critical" style={{ marginLeft: 4, fontSize: 10 }}>
                            CONFLICTED
                          </span>
                        )}
                      </div>
                    </td>
                    <td><span className="badge badge-info">{a.status}</span></td>
                    <td><span className={`badge ${statusBadge(a.telegram_status)}`}>{a.telegram_status || 'NONE'}</span></td>
                    <td><span className={`badge ${statusBadge(a.browser_push_status)}`}>{a.browser_push_status || 'NONE'}</span></td>
                    <td style={{ fontSize: 12 }}>
                      <div>Recipients: {a.recipient_count ?? 0}</div>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Retry: {a.retry_status || 'NONE'}</div>
                    </td>
                    <td style={{ fontSize: 11 }}>
                      <div>{new Date(a.created_at).toLocaleString()}</div>
                      {a.last_notification_attempt && (
                        <div style={{ color: 'var(--text-muted)' }}>Sent: {new Date(a.last_notification_attempt).toLocaleTimeString()}</div>
                      )}
                    </td>
                    <td className="controls">
                      <button type="button" className="btn-secondary" onClick={() => openDetail(a.alert_uid)}>Investigate</button>
                      {isAdmin && (
                        <>
                          <button type="button" className="btn" disabled={sendingUid === a.alert_uid} onClick={() => sendAlertViaTelegram(a)}>
                            Telegram
                          </button>
                          <button type="button" className="btn-secondary" disabled={sendingUid === a.alert_uid} onClick={() => sendAlertViaPush(a)}>
                            Push
                          </button>
                          <button type="button" className="btn-secondary" disabled={sendingUid === a.alert_uid} onClick={() => sendAlertViaWhatsApp(a)}>
                            WhatsApp
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {detail && (
        <div className="panel" style={{ alignSelf: 'start' }}>
          <div className="panel-header">
            <h4 className="panel-title">Case {detail.alert_uid} ({detail.status})</h4>
            <button type="button" className="btn-secondary" onClick={() => setDetail(null)}>Close</button>
          </div>
          <p style={{ fontSize: 13 }}><strong>{detail.cve_id}</strong> on <strong>{detail.technology_name}</strong></p>
          {detail.cvss_score != null && (
            <div style={{ fontSize: 12, marginBottom: 8 }}>
              <strong>Primary CVSS:</strong> {detail.cvss_score} {detail.cvss_version ? `(v${detail.cvss_version})` : ''} —{' '}
              <code>{detail.cvss_vector || 'N/A'}</code>{' '}
              {detail.cvss_provenance?.overall_status && (
                <span className={`badge ${provenanceBadgeClass(detail.cvss_provenance.overall_status)}`}>
                  {provenanceLabel(detail.cvss_provenance.overall_status)}
                </span>
              )}
              {detail.cvss_provenance?.has_conflict && (
                <div style={{ fontSize: 11, color: '#f97316', marginTop: 3 }}>
                  Source Conflict: {summarizeConflictingMetrics(detail.cvss_metrics)}
                </div>
              )}
              {detail.cvss_metrics?.length > 0 && (
                <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 3 }}>
                  All stored CVSS:{' '}
                  {detail.cvss_metrics
                    .map((cm: any) => `v${cm.cvss_version}: ${cm.score ?? 'N/A'} (${cm.severity}, ${cm.source}, ${provenanceLabel(cm.provenance_status)}${cm.consistency_status && cm.consistency_status !== 'NOT_COMPARABLE' ? `/${cm.consistency_status}` : ''})`)
                    .join(' | ')}
                </div>
              )}
            </div>
          )}
          <p style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{detail.summary?.rationale}</p>

          {canInvestigate ? (
          <form onSubmit={submitInvestigation} style={{ marginTop: 14 }}>
            {msg && <div className="banner-warn">{msg}</div>}
            <div className="form-group">
              <label>Workflow Action</label>
              <select value={action} onChange={(e) => setAction(e.target.value)}>
                <option value="ACKNOWLEDGE">Acknowledge Alert</option>
                <option value="INVESTIGATE">Start Investigation</option>
                <option value="VERIFY_VERSION">Verify Installed Version</option>
                <option value="RESOLVE">Mark Resolved / Mitigated</option>
                <option value="REOPEN">Reopen Alert</option>
                <option value="COMMENT">Add Analyst Note</option>
              </select>
            </div>
            {action === 'VERIFY_VERSION' && (
              <div className="form-group">
                <label>Verified Installed Version (e.g., 3.0.14)</label>
                <input required value={verifiedVer} onChange={(e) => setVerifiedVer(e.target.value)} placeholder="Exact verified version" />
              </div>
            )}
            {action === 'VERIFY_VERSION' && (
              <div className="form-group">
                <label>Disposition</label>
                <select value={disposition} onChange={(e) => setDisposition(e.target.value)}>
                  <option value="">Auto-evaluate</option>
                  <option value="CONFIRMED_AFFECTED">Confirm Affected</option>
                  <option value="NOT_AFFECTED">Mark Not Affected</option>
                </select>
              </div>
            )}
            <div className="form-group">
              <label>Investigation Notes</label>
              <textarea required rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Record evidence, host check output, or remediation ticket..." />
            </div>
            <button className="btn" type="submit">Submit Update</button>
          </form>
          ) : (
            <div className="banner-warn" style={{ marginTop: 12 }}>Read-only access: investigation updates require Analyst or Admin permissions.</div>
          )}

          <h5 style={{ marginTop: 18, marginBottom: 8 }}>Audit Trail</h5>
          {detail.investigations.map((inv: any) => (
            <div key={inv.id} style={{ borderTop: '1px solid var(--border)', padding: '8px 0', fontSize: 12 }}>
              <strong>{inv.action}</strong> by {inv.analyst_username || inv.actor_username || 'Unknown'} <span style={{ color: 'var(--text-muted)' }}>({new Date(inv.created_at).toLocaleString()})</span>
              <div>{inv.notes}</div>
            </div>
          ))}
        </div>
      )}
      <ConfirmDialog dialog={confirmDlg} busy={Boolean(sendingUid)} onCancel={() => setConfirmDlg(null)} />
    </div>
  );
};
