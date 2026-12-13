import React, { useState } from 'react';
import { hasPermission } from '../api/client';
import { OverviewData } from '../types';

interface Props {
  data: OverviewData | null;
  onSyncNow: () => void;
  syncing: boolean;
  onNavigate?: (sec: any) => void;
}

const SEV_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
  UNKNOWN: '#a855f7',
};

export const OverviewPage: React.FC<Props> = ({ data, onSyncNow, syncing, onNavigate }) => {
  const [selectedSeverity, setSelectedSeverity] = useState<string | null>(null);

  if (!data) return <div className="panel">Loading intelligence overview...</div>;

  const {
    metrics,
    data_quality,
    category_breakdown,
    severity_breakdown,
    cvss_distribution,
    vulnerability_trend,
    top_affected_technologies,
    sources_summary,
  } = data;

  const sevEntries = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].map((k) => ({
    key: k,
    count: severity_breakdown?.[k] || 0,
    color: SEV_COLORS[k],
  }));
  const maxSev = Math.max(1, ...sevEntries.map((s) => s.count));

  const cvssEntries = ['9.0-10.0', '7.0-8.9', '4.0-6.9', '0.1-3.9', 'UNSCORED'].map((k) => ({
    key: k,
    count: cvss_distribution?.[k] || 0,
  }));
  const maxCvss = Math.max(1, ...cvssEntries.map((c) => c.count));

  const openTotal = metrics.open_findings || 0;
  const resolvedTotal = metrics.resolved_findings || 0;
  const totalAlerts = Math.max(1, openTotal + resolvedTotal);
  const openPct = Math.round((openTotal / totalAlerts) * 100);

  const maxTrend = Math.max(1, ...(vulnerability_trend || []).map((t) => t.count));

  return (
    <div>
      <div className="banner-warn">
        <strong>Inventory & Scope Transparency:</strong> {data_quality.versions_unknown.toLocaleString()} packages have{' '}
        <code>UNKNOWN</code> installed versions, {data_quality.versions_embedded_in_name.toLocaleString()} have embedded
        name versions, and {data_quality.versions_explicit_verified.toLocaleString()} are host-verified. Unverified matches
        remain classified as <code>POTENTIAL_MATCH</code> until version verification.
      </div>

      {/* A. Executive Overview KPI Cards */}
      <div className="grid-cards">
        <div className="card">
          <div className="metric-label">Inventory Packages</div>
          <div className="metric-val">{metrics.unique_normalized_packages.toLocaleString()}</div>
          <div className="metric-sub">Raw rows: {metrics.total_inventory_entries.toLocaleString()}</div>
        </div>
        <div className="card">
          <div className="metric-label">Intelligence Records</div>
          <div className="metric-val">{metrics.cves_collected.toLocaleString()}</div>
          <div className="metric-sub">
            CVEs: {(metrics.cve_records_count ?? metrics.cves_collected).toLocaleString()} | Advisories:{' '}
            {(metrics.advisory_records_count ?? 0).toLocaleString()} | KEV: {metrics.kev_catalog_count.toLocaleString()}
          </div>
        </div>
        <div className="card">
          <div className="metric-label">Total Matched Findings</div>
          <div className="metric-val">{metrics.total_matched_findings.toLocaleString()}</div>
          <div className="metric-sub">Confirmed: {metrics.confirmed_affected_packages} | Potential: {metrics.potential_matches}</div>
        </div>
        <div className="card">
          <div className="metric-label">Confirmed Vulnerabilities</div>
          <div className="metric-val" style={{ color: 'var(--p1)' }}>{metrics.confirmed_affected_packages.toLocaleString()}</div>
          <div className="metric-sub">Verified version match</div>
        </div>
        <div className="card">
          <div className="metric-label">Potential / Unknown</div>
          <div className="metric-val" style={{ color: 'var(--p3)' }}>{metrics.potential_matches.toLocaleString()}</div>
          <div className="metric-sub">Unknown classification: {metrics.unknown_matches}</div>
        </div>
        <div className="card">
          <div className="metric-label">Critical / High Severity</div>
          <div className="metric-val" style={{ color: 'var(--p2)' }}>
            {(severity_breakdown?.CRITICAL || 0).toLocaleString()} / {(severity_breakdown?.HIGH || 0).toLocaleString()}
          </div>
          <div className="metric-sub">Medium: {severity_breakdown?.MEDIUM || 0} | Low: {severity_breakdown?.LOW || 0}</div>
        </div>
        <div className="card">
          <div className="metric-label">Open vs Resolved Alerts</div>
          <div className="metric-val">{openTotal.toLocaleString()} / {resolvedTotal.toLocaleString()}</div>
          <div className="metric-sub">New findings today: {metrics.new_findings_today}</div>
        </div>
        <div className="card">
          <div className="metric-label">Notifications Sent / Failed</div>
          <div className="metric-val">{metrics.notifications_sent.toLocaleString()} / <span style={{ color: metrics.failed_notifications > 0 ? 'var(--p1)' : 'inherit' }}>{metrics.failed_notifications}</span></div>
          <div className="metric-sub">
            Source errors: <strong style={{ color: (metrics.source_sync_failures || 0) > 0 ? 'var(--p1)' : 'inherit' }}>{metrics.source_sync_failures || 0}</strong> | Last scan: {metrics.last_successful_sync ? new Date(metrics.last_successful_sync).toLocaleString() : 'Not run'}
          </div>
        </div>
      </div>

      {/* B. Vulnerability Severity Overview (Interactive Charts from DB) */}
      <div className="grid-two">
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Severity Distribution (Active Findings)</h3>
            {selectedSeverity && (
              <button type="button" className="btn-secondary" onClick={() => setSelectedSeverity(null)}>
                Clear Filter ({selectedSeverity})
              </button>
            )}
          </div>
          {sevEntries.map((s) => (
            <div
              key={s.key}
              className="bar-row"
              style={{
                cursor: 'pointer',
                opacity: selectedSeverity && selectedSeverity !== s.key ? 0.45 : 1,
              }}
              onClick={() => setSelectedSeverity(selectedSeverity === s.key ? null : s.key)}
              title="Click to highlight severity"
            >
              <span className="bar-label">{s.key}</span>
              <div className="bar-track">
                <div
                  className="bar-fill"
                  style={{ width: `${Math.round((s.count / maxSev) * 100)}%`, background: s.color }}
                />
              </div>
              <span className="bar-val">{s.count.toLocaleString()}</span>
            </div>
          ))}
          <div style={{ marginTop: 14, display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)' }}>
            <span>Open Alerts Ratio: <strong>{openPct}%</strong> Open ({openTotal}) / <strong>{100 - openPct}%</strong> Resolved ({resolvedTotal})</span>
            {onNavigate && (
              <button type="button" className="btn-secondary" onClick={() => onNavigate('findings')}>
                Inspect Findings
              </button>
            )}
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">CVSS Score Distribution</h3>
            <span className="badge badge-info">Actual DB Scores</span>
          </div>
          {cvssEntries.map((c) => (
            <div key={c.key} className="bar-row">
              <span className="bar-label">{c.key}</span>
              <div className="bar-track">
                <div
                  className="bar-fill"
                  style={{
                    width: `${Math.round((c.count / maxCvss) * 100)}%`,
                    background:
                      c.key === '9.0-10.0'
                        ? '#ef4444'
                        : c.key === '7.0-8.9'
                        ? '#f97316'
                        : c.key === '4.0-6.9'
                        ? '#eab308'
                        : c.key === '0.1-3.9'
                        ? '#22c55e'
                        : '#64748b',
                  }}
                />
              </div>
              <span className="bar-val">{c.count.toLocaleString()}</span>
            </div>
          ))}
          <div style={{ marginTop: 12, fontSize: 12, color: 'var(--text-secondary)' }}>
            Last Inventory Update:{' '}
            <strong>{metrics.last_inventory_update ? new Date(metrics.last_inventory_update).toLocaleString() : 'Never'}</strong>
          </div>
        </div>
      </div>

      {/* Alert Trend & Top Affected Technologies */}
      <div className="grid-two">
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Alert Detection Trend Over Time</h3>
            <span className="badge badge-info">{vulnerability_trend?.length || 0} Active Day(s)</span>
          </div>
          {(!vulnerability_trend || vulnerability_trend.length === 0) ? (
            <p style={{ color: 'var(--text-secondary)', fontSize: 13 }}>No alert trend data yet.</p>
          ) : (
            <div style={{ display: 'flex', alignItems: 'flex-end', gap: 8, height: 140, paddingTop: 16 }}>
              {vulnerability_trend.map((pt) => (
                <div key={pt.date} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', height: '100%', justifyContent: 'flex-end' }}>
                  <span style={{ fontSize: 11, fontWeight: 600, marginBottom: 4 }}>{pt.count}</span>
                  <div
                    style={{
                      width: '100%',
                      maxWidth: 34,
                      height: `${Math.max(8, Math.round((pt.count / maxTrend) * 95))}px`,
                      background: 'var(--accent)',
                      borderRadius: '4px 4px 0 0',
                    }}
                    title={`${pt.date}: ${pt.count} alert(s)`}
                  />
                  <span style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 6 }}>{pt.date.slice(5)}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Top Affected Technologies (Confirmed + Potential)</h3>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Technology</th>
                  <th>Version Confidence</th>
                  <th>Findings</th>
                </tr>
              </thead>
              <tbody>
                {(top_affected_technologies || []).length === 0 ? (
                  <tr><td colSpan={3} style={{ color: 'var(--text-secondary)' }}>No matched technologies recorded yet.</td></tr>
                ) : (
                  top_affected_technologies.map((t) => (
                    <tr key={`${t.technology}-${t.version_status}`}>
                      <td><strong>{t.technology}</strong></td>
                      <td><span className="badge badge-unknown">{t.version_status}</span></td>
                      <td><strong>{t.finding_count}</strong></td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Category Breakdown & Sync Health */}
      <div className="grid-two">
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Inventory Category Breakdown</h3>
            <span className="badge badge-info">14 Standard Categories</span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Category</th>
                  <th>Packages</th>
                </tr>
              </thead>
              <tbody>
                {category_breakdown.map((c) => (
                  <tr key={c.category}>
                    <td>{c.category}</td>
                    <td><strong>{c.count.toLocaleString()}</strong></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">CVE Intelligence Sources & Manual Scan</h3>
            {hasPermission('cve.manage') && (
              <button type="button" className="btn" onClick={onSyncNow} disabled={syncing}>
                {syncing ? 'Synchronizing...' : 'Run Sync & Scan Now'}
              </button>
            )}
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 0 }}>
            Last successful sync:{' '}
            {metrics.last_successful_sync ? new Date(metrics.last_successful_sync).toLocaleString() : 'Never run'}
          </p>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Status</th>
                  <th>Backfill</th>
                  <th>Records</th>
                  <th>Last Sync</th>
                </tr>
              </thead>
              <tbody>
                {sources_summary.map((s) => (
                  <tr key={s.name}>
                    <td>{s.display_name}</td>
                    <td>
                      <span className={`badge ${s.status === 'HEALTHY' ? 'badge-ok' : s.status === 'DEGRADED' ? 'badge-medium' : s.status === 'ERROR' ? 'badge-critical' : 'badge-info'}`}>
                        {s.status}
                      </span>
                    </td>
                    <td style={{ fontSize: 11 }}>{s.backfill_status || 'N/A'}</td>
                    <td>{s.records_collected.toLocaleString()}</td>
                    <td style={{ fontSize: 12 }}>{s.last_successful_sync ? new Date(s.last_successful_sync).toLocaleString() : 'Never'}</td>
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
