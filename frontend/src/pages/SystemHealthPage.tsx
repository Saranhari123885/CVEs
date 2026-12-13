import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch, downloadCsv, hasPermission } from '../api/client';

export const SystemHealthPage: React.FC = () => {
  const canViewCve = hasPermission('cve.view');
  const canManageCve = hasPermission('cve.manage');
  const canViewReports = hasPermission('reports.view');

  const [health, setHealth] = useState<any>(null);
  const [jobsData, setJobsData] = useState<any>({ scheduler: {}, jobs: [] });
  const [sources, setSources] = useState<any[]>([]);
  const [reportTypes, setReportTypes] = useState<any[]>([]);
  const [syncing, setSyncing] = useState(false);
  const [sourceSyncing, setSourceSyncing] = useState<string | null>(null);
  const [msg, setMsg] = useState('');

  const load = useCallback(async () => {
    const [h, j, s, r] = await Promise.all([
      apiFetch('/system/health'),
      canViewCve ? apiFetch('/monitoring/jobs') : Promise.resolve({ scheduler: {}, jobs: [] }),
      canViewCve ? apiFetch('/monitoring/sources') : Promise.resolve([]),
      canViewReports ? apiFetch('/reports/types') : Promise.resolve([]),
    ]);
    setHealth(h);
    setJobsData(j);
    setSources(s);
    setReportTypes(r);
  }, [canViewCve, canViewReports]);

  useEffect(() => {
    let active = true;
    void Promise.resolve()
      .then(() => {
        if (active) return load();
      })
      .catch((e: any) => {
        if (active) setMsg(e.message || 'Failed to load system health');
      });
    return () => {
      active = false;
    };
  }, [load]);

  const handleManualSync = async () => {
    setSyncing(true);
    setMsg('');
    try {
      const res = await apiFetch('/monitoring/sync-now', { method: 'POST' });
      setMsg(`Sync job ${res.job_uid} completed (${res.status}): ${res.cves_fetched} CVEs processed.`);
      await load();
    } catch (e: any) {
      setMsg(e.message);
    } finally {
      setSyncing(false);
    }
  };

  const toggleSource = async (name: string, enabled: boolean) => {
    setMsg('');
    try {
      await apiFetch(`/monitoring/sources/${name}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !enabled }),
      });
      await load();
    } catch (e: any) {
      setMsg(e.message);
    }
  };

  const handleSourceSync = async (sourceName: string) => {
    setSourceSyncing(sourceName);
    setMsg('');
    try {
      const res = await apiFetch(`/monitoring/sources/${encodeURIComponent(sourceName)}/sync`, { method: 'POST' });
      const sr = res.result || {};
      setMsg(
        `Source ${sourceName} sync (${sr.status || 'DONE'}): retrieved ${sr.cves_processed ?? 0}, inserted ${sr.inserted ?? 0}, updated ${sr.updated ?? 0}, matches evaluated ${res.matching?.evaluated_pairs ?? 0}.`
      );
      await load();
    } catch (e: any) {
      setMsg(e.message || `Failed syncing ${sourceName}`);
    } finally {
      setSourceSyncing(null);
    }
  };

  const statusBadge = (s: string) =>
    s === 'HEALTHY' || s === 'RUNNING' ? 'badge-ok' : s === 'CONFIGURED' ? 'badge-info' : s === 'DEGRADED' ? 'badge-medium' : s === 'DISABLED' ? 'badge-unknown' : 'badge-critical';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {msg && <div className="banner-warn">{msg}</div>}

      {health && (
        <div className="grid-cards">
          <div className="card">
            <div className="metric-label">Backend Service</div>
            <div style={{ marginBottom: 6 }}><span className={`badge ${statusBadge(health.backend.status)}`}>{health.backend.status}</span></div>
            <div className="metric-sub">Env: {health.backend.app_env} | v{health.backend.version}</div>
          </div>
          <div className="card">
            <div className="metric-label">Database Connectivity</div>
            <div style={{ marginBottom: 6 }}><span className={`badge ${statusBadge(health.database.status)}`}>{health.database.status}</span></div>
            <div className="metric-sub">Dialect: {health.database.dialect}</div>
          </div>
          <div className="card">
            <div className="metric-label">5-Min CVE Scheduler</div>
            <div style={{ marginBottom: 6 }}><span className={`badge ${statusBadge(health.scheduler.status)}`}>{health.scheduler.status}</span></div>
            <div className="metric-sub">Next run: {health.scheduler.next_run_utc ? new Date(health.scheduler.next_run_utc).toLocaleTimeString() : 'N/A'}</div>
          </div>
          <div className="card">
            <div className="metric-label">Notification Outbox Queue</div>
            <div style={{ marginBottom: 6 }}><span className={`badge ${statusBadge(health.notification_manager.status)}`}>{health.notification_manager.status}</span></div>
            <div className="metric-sub">Pending: {health.notification_manager.pending_queue} | Failed: {health.notification_manager.failed_events}</div>
          </div>
          <div className="card">
            <div className="metric-label">Telegram Provider</div>
            <div style={{ marginBottom: 6 }}><span className={`badge ${statusBadge(health.telegram_provider.status)}`}>{health.telegram_provider.status}</span></div>
            <div className="metric-sub">Bot: {health.telegram_provider.bot_username ? `@${health.telegram_provider.bot_username}` : 'Not checked'} | Approved: {health.telegram_provider.approved_recipients}</div>
          </div>
          <div className="card">
            <div className="metric-label">Browser Push (VAPID)</div>
            <div style={{ marginBottom: 6 }}><span className={`badge ${statusBadge(health.browser_push_provider.status)}`}>{health.browser_push_provider.status}</span></div>
            <div className="metric-sub">Active devices: {health.browser_push_provider.active_subscriptions}</div>
          </div>
          <div className="card">
            <div className="metric-label">Failed Background Jobs</div>
            <div className="metric-val" style={{ color: health.failed_background_jobs > 0 ? 'var(--p1)' : 'inherit' }}>{health.failed_background_jobs}</div>
            <div className="metric-sub">Last CVE Sync: {health.last_cve_sync.finished_at ? new Date(health.last_cve_sync.finished_at).toLocaleString() : 'Never'}</div>
          </div>
          <div className="card">
            <div className="metric-label">Last Notification Success</div>
            <div className="metric-sub" style={{ fontSize: 13, color: 'var(--text-primary)', fontWeight: 600 }}>
              {health.notification_manager.last_successful_notification
                ? new Date(health.notification_manager.last_successful_notification).toLocaleString()
                : 'None recorded yet'}
            </div>
            <div className="metric-sub">Last Inventory: {health.last_inventory_import.imported_at ? new Date(health.last_inventory_import.imported_at).toLocaleDateString() : 'None'}</div>
          </div>
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">CVE Data Sources & Sync Pipeline</h3>
          {canManageCve && (
            <button type="button" className="btn" onClick={handleManualSync} disabled={syncing}>
              {syncing ? 'Running Sync Cycle...' : 'Trigger Manual CVE Sync'}
            </button>
          )}
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Source</th>
                <th>Status</th>
                <th>Backfill</th>
                <th>Retrieved / New / Upd / Fail</th>
                <th>Last Sync & Next Run</th>
                <th>Last Error</th>
                {canManageCve && <th>Controls</th>}
              </tr>
            </thead>
            <tbody>
              {sources.map((s) => (
                <tr key={s.name}>
                  <td>
                    <strong>{s.display_name}</strong>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Every {s.sync_interval_minutes} min</div>
                  </td>
                  <td><span className={`badge ${statusBadge(s.status)}`}>{s.status}</span></td>
                  <td style={{ fontSize: 12 }}>
                    <span className="badge badge-info">{s.backfill_status || 'N/A'}</span>
                    {s.backfill_total ? ` (${s.backfill_processed || 0}/${s.backfill_total})` : ''}
                  </td>
                  <td style={{ fontSize: 12 }}>
                    {(s.retrieved_count ?? s.records_collected ?? 0).toLocaleString()} / {s.inserted_count ?? 0} / {s.updated_count ?? 0} / <span style={{ color: (s.failed_count || 0) > 0 ? 'var(--p1)' : 'inherit' }}>{s.failed_count ?? 0}</span>
                  </td>
                  <td style={{ fontSize: 11 }}>
                    <div>OK: {s.last_successful_sync ? new Date(s.last_successful_sync).toLocaleString() : 'Never'}</div>
                    <div style={{ color: 'var(--text-muted)' }}>Next: {s.next_sync_at ? new Date(s.next_sync_at).toLocaleTimeString() : 'Auto'}</div>
                  </td>
                  <td style={{ fontSize: 11, maxWidth: 200, color: s.last_error ? 'var(--p1)' : 'var(--text-muted)' }}>
                    {s.last_error ? s.last_error.slice(0, 90) : 'None'}
                  </td>
                  {canManageCve && (
                    <td className="controls">
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={!s.enabled || sourceSyncing === s.name}
                        onClick={() => handleSourceSync(s.name)}
                      >
                        {sourceSyncing === s.name ? 'Syncing...' : 'Sync Now'}
                      </button>
                      <button type="button" className="btn-secondary" onClick={() => toggleSource(s.name, s.enabled)}>
                        {s.enabled ? 'Disable' : 'Enable'}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid-two">
        <div className="panel">
          <div className="panel-header"><h3 className="panel-title">Recent Background Sync Jobs</h3></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Job UID</th><th>Trigger</th><th>Status</th><th>CVEs</th><th>Alerts</th><th>Finished</th></tr></thead>
              <tbody>
                {(jobsData.jobs || []).slice(0, 12).map((j: any) => (
                  <tr key={j.job_uid}>
                    <td><code>{j.job_uid}</code></td>
                    <td>{j.trigger_type}</td>
                    <td><span className={`badge ${j.status === 'COMPLETED' ? 'badge-ok' : j.status === 'FAILED' ? 'badge-critical' : 'badge-info'}`}>{j.status}</span></td>
                    <td>{j.cves_fetched}</td>
                    <td>{j.alerts_generated}</td>
                    <td style={{ fontSize: 12 }}>{j.finished_at ? new Date(j.finished_at).toLocaleString() : 'Running'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header"><h3 className="panel-title">Compliance Reports & Exports</h3></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Report</th><th>Exports</th></tr></thead>
              <tbody>
                {reportTypes.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <strong>{r.label || r.name || r.id}</strong>
                      {r.description && <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>{r.description}</div>}
                    </td>
                    <td className="controls">
                      <button type="button" className="btn-secondary" onClick={() => downloadCsv(`/reports/download?report_type=${encodeURIComponent(r.id)}&fmt=pdf`, `${r.id}.pdf`).catch((e: any) => setMsg(e.message || 'Export failed'))}>PDF</button>
                      <button type="button" className="btn-secondary" onClick={() => downloadCsv(`/reports/download?report_type=${encodeURIComponent(r.id)}&fmt=xlsx`, `${r.id}.xlsx`).catch((e: any) => setMsg(e.message || 'Export failed'))}>XLSX</button>
                      <button type="button" className="btn-secondary" onClick={() => downloadCsv(`/reports/download?report_type=${encodeURIComponent(r.id)}&fmt=csv`, `${r.id}.csv`).catch((e: any) => setMsg(e.message || 'Export failed'))}>CSV</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};

