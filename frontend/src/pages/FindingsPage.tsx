import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch, downloadCsv } from '../api/client';
import {
  consistencyBadgeClass,
  consistencyLabel,
  provenanceBadgeClass,
  provenanceLabel,
  summarizeConflictingMetrics,
} from '../utils/cvssProvenance';

interface Props {
  mode: 'cves' | 'findings';
}

type FindingTab =
  | 'CONFIRMED_AFFECTED'
  | 'POTENTIAL_MATCH'
  | 'RELATED_MATCH'
  | 'NOT_AFFECTED'
  | 'UNKNOWN'
  | 'KEV_ONLY'
  | 'ALL';

export const FindingsPage: React.FC<Props> = ({ mode }) => {
  const [items, setItems] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');

  // CVE filters & detail
  const [packageFilter, setPackageFilter] = useState('');
  const [appliedPackageFilter, setAppliedPackageFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [minCvss, setMinCvss] = useState('');
  const [publishedFrom, setPublishedFrom] = useState('');
  const [modifiedFrom, setModifiedFrom] = useState('');
  const [kevOnlyCve, setKevOnlyCve] = useState(false);
  const [cveDetail, setCveDetail] = useState<any | null>(null);

  // Findings tabs & filters
  const [findingTab, setFindingTab] = useState<FindingTab>('ALL');
  const [priorityFilter, setPriorityFilter] = useState('');
  const [selectedEvidence, setSelectedEvidence] = useState<any | null>(null);
  const [errMsg, setErrMsg] = useState('');

  const isSafeHttpUrl = (raw: string): boolean => {
    try {
      const u = new URL(raw);
      return u.protocol === 'https:' || u.protocol === 'http:';
    } catch {
      return false;
    }
  };

  const load = useCallback(async () => {
    setErrMsg('');
    try {
      if (mode === 'cves') {
        const p = new URLSearchParams({ page: String(page), page_size: '40' });
        if (appliedSearch) p.set('search', appliedSearch);
        if (appliedPackageFilter) p.set('package', appliedPackageFilter);
        if (severityFilter) p.set('severity', severityFilter);
        if (sourceFilter) p.set('source', sourceFilter);
        if (minCvss) p.set('min_cvss', minCvss);
        if (publishedFrom) p.set('published_from', publishedFrom);
        if (modifiedFrom) p.set('modified_from', modifiedFrom);
        if (kevOnlyCve) p.set('kev_only', 'true');
        const res = await apiFetch(`/cves?${p.toString()}`);
        setItems(res.items);
        setTotal(res.total);
      } else {
        const p = new URLSearchParams({ page: String(page), page_size: '40' });
        if (findingTab === 'KEV_ONLY') {
          p.set('kev_only', 'true');
        } else if (findingTab !== 'ALL') {
          p.set('classification', findingTab);
        }
        if (priorityFilter) p.set('priority', priorityFilter);
        if (appliedSearch) p.set('search', appliedSearch);
        const res = await apiFetch(`/matches?${p.toString()}`);
        setItems(res.items);
        setTotal(res.total);
      }
    } catch (e: any) {
      setErrMsg(e.message || 'Failed to load data.');
    }
  }, [
    appliedPackageFilter,
    appliedSearch,
    findingTab,
    kevOnlyCve,
    minCvss,
    mode,
    modifiedFrom,
    page,
    priorityFilter,
    publishedFrom,
    severityFilter,
    sourceFilter,
  ]);

  const resetPagingOnFilterChange = () => {
    setSelectedEvidence(null);
    setCveDetail(null);
    setPage(1);
  };

  useEffect(() => {
    let active = true;
    void Promise.resolve().then(() => {
      if (active) return load();
    });
    return () => {
      active = false;
    };
  }, [load]);

  const openCveDetail = async (cveId: string) => {
    try {
      const d = await apiFetch(`/cves/${encodeURIComponent(cveId)}`);
      setCveDetail(d);
    } catch {
      setCveDetail(null);
    }
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: cveDetail || selectedEvidence ? '1.35fr 1fr' : '1fr', gap: 18 }}>
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">
            {mode === 'cves' ? `CVE Intelligence Repository (${total.toLocaleString()})` : `Vulnerability Findings (${total.toLocaleString()})`}
          </h3>
          <div className="controls">
            <input
              placeholder={mode === 'cves' ? 'Search CVE ID or keyword...' : 'Search CVE or package...'}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  if (page === 1 && appliedSearch === search && appliedPackageFilter === packageFilter) load();
                  else {
                    setAppliedSearch(search);
                    setAppliedPackageFilter(packageFilter);
                    resetPagingOnFilterChange();
                  }
                }
              }}
            />
            {mode === 'cves' ? (
              <>
                <input
                  placeholder="Package / product..."
                  value={packageFilter}
                  onChange={(e) => setPackageFilter(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      if (page === 1 && appliedSearch === search && appliedPackageFilter === packageFilter) load();
                      else {
                        setAppliedSearch(search);
                        setAppliedPackageFilter(packageFilter);
                        resetPagingOnFilterChange();
                      }
                    }
                  }}
                  style={{ width: 145 }}
                />
                <select value={severityFilter} onChange={(e) => { resetPagingOnFilterChange(); setSeverityFilter(e.target.value); }}>
                  <option value="">All Severities</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
                <select value={sourceFilter} onChange={(e) => { resetPagingOnFilterChange(); setSourceFilter(e.target.value); }}>
                  <option value="">All Sources</option>
                  <option value="NVD">NVD</option>
                  <option value="CISA_KEV">CISA_KEV</option>
                  <option value="UBUNTU_USN">UBUNTU_USN</option>
                  <option value="DEBIAN_TRACKER">DEBIAN_TRACKER</option>
                  <option value="REDHAT_RHSA">REDHAT_RHSA</option>
                  <option value="GITHUB_GHSA">GITHUB_GHSA</option>
                  <option value="OSV">OSV</option>
                  <option value="MSRC">MSRC</option>
                </select>
                <select value={minCvss} onChange={(e) => { resetPagingOnFilterChange(); setMinCvss(e.target.value); }} title="Minimum CVSS">
                  <option value="">Any CVSS</option>
                  <option value="9">CVSS ≥ 9.0</option>
                  <option value="7">CVSS ≥ 7.0</option>
                  <option value="4">CVSS ≥ 4.0</option>
                </select>
                <input
                  type="date"
                  value={publishedFrom}
                  onChange={(e) => { resetPagingOnFilterChange(); setPublishedFrom(e.target.value); }}
                  title="Published From"
                />
                <input
                  type="date"
                  value={modifiedFrom}
                  onChange={(e) => { resetPagingOnFilterChange(); setModifiedFrom(e.target.value); }}
                  title="Last Modified From"
                />
                <label style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 12 }}>
                  <input type="checkbox" checked={kevOnlyCve} onChange={(e) => { resetPagingOnFilterChange(); setKevOnlyCve(e.target.checked); }} />
                  KEV Only
                </label>
              </>
            ) : (
              <>
                <select value={priorityFilter} onChange={(e) => { resetPagingOnFilterChange(); setPriorityFilter(e.target.value); }}>
                  <option value="">All Priorities</option>
                  <option value="P1">P1 (Critical)</option>
                  <option value="P2">P2 (High)</option>
                  <option value="P3">P3 (Medium)</option>
                  <option value="P4">P4 (Low)</option>
                </select>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => {
                    const q = findingTab !== 'ALL' && findingTab !== 'KEV_ONLY' ? `?classification=${encodeURIComponent(findingTab)}` : '';
                    downloadCsv(`/matches/export.csv${q}`, `findings_${findingTab.toLowerCase()}.csv`).catch((e: any) =>
                      setErrMsg(e.message || 'CSV export failed.')
                    );
                  }}
                >
                  Export CSV
                </button>
              </>
            )}
            <button type="button" className="btn-secondary" onClick={() => { if (page === 1 && appliedSearch === search && appliedPackageFilter === packageFilter) load(); else { setAppliedSearch(search); setAppliedPackageFilter(packageFilter); resetPagingOnFilterChange(); } }}>Search</button>
          </div>
        </div>

        {errMsg && <div className="banner-warn">{errMsg}</div>}

        {mode === 'findings' && (
          <div className="tabs">
            {(
              [
                ['ALL', 'All Findings'],
                ['CONFIRMED_AFFECTED', 'Confirmed'],
                ['POTENTIAL_MATCH', 'Potential'],
                ['RELATED_MATCH', 'Related'],
                ['NOT_AFFECTED', 'Not Affected'],
                ['UNKNOWN', 'Unknown'],
                ['KEV_ONLY', 'CISA KEV'],
              ] as [FindingTab, string][]
            ).map(([k, label]) => (
              <button
                type="button"
                key={k}
                className={`tab-btn ${findingTab === k ? 'active' : ''}`}
                onClick={() => { resetPagingOnFilterChange(); setFindingTab(k); }}
              >
                {label}
              </button>
            ))}
          </div>
        )}

        {mode === 'findings' && findingTab === 'POTENTIAL_MATCH' && (
          <div className="banner-warn">
            Potential exposure – installed version and affected status not yet verified. Verify package versions before declaring confirmed exposure.
          </div>
        )}

        {items.length === 0 ? (
          <p style={{ color: 'var(--text-secondary)' }}>No matching records found.</p>
        ) : mode === 'cves' ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>CVE ID</th>
                  <th>Severity / CVSS</th>
                  <th>KEV</th>
                  <th>EPSS</th>
                  <th>Source</th>
                  <th>Published</th>
                  <th>Summary</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {items.map((c) => {
                  const altCvss = Object.entries(c.cvss_details || {})
                    .filter(([v, info]: [string, any]) => v !== c.cvss_version && info?.score != null);
                  return (
                    <tr key={c.cve_id}>
                      <td><strong>{c.cve_id}</strong></td>
                      <td>
                        <span className={`badge badge-${(c.severity || 'unknown').toLowerCase()}`}>
                          {c.severity || 'UNKNOWN'}{' '}
                          {c.cvss_score != null ? `(${c.cvss_score}${c.cvss_version ? ` v${c.cvss_version}` : ''})` : ''}
                        </span>
                        {c.cvss_provenance?.overall_status && (
                          <span
                            className={`badge ${provenanceBadgeClass(c.cvss_provenance.overall_status)}`}
                            style={{ marginLeft: 4, fontSize: 10 }}
                            title={
                              c.cvss_provenance.has_conflict
                                ? summarizeConflictingMetrics(c.cvss_metrics)
                                : provenanceLabel(c.cvss_provenance.overall_status)
                            }
                          >
                            {c.cvss_provenance.overall_status}
                          </span>
                        )}
                        {c.cvss_provenance?.has_conflict && (
                          <span className="badge badge-critical" style={{ marginLeft: 4, fontSize: 10 }}>
                            CONFLICTED
                          </span>
                        )}
                        {c.cvss_provenance?.has_conflict && (
                          <div style={{ fontSize: 10, color: '#f97316', marginTop: 2 }}>
                            Conflict: {summarizeConflictingMetrics(c.cvss_metrics)}
                          </div>
                        )}
                        {altCvss.length > 0 && (
                          <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 3 }}>
                            {altCvss.map(([v, info]: [string, any]) => `v${v}: ${info.score} ${info.severity || ''}`).join(' | ')}
                          </div>
                        )}
                      </td>
                      <td>{c.is_kev ? <span className="badge badge-critical">KEV</span> : 'No'}</td>
                      <td>{c.epss_score != null ? c.epss_score.toFixed(3) : 'UNKNOWN'}</td>
                      <td>{c.primary_source_name}</td>
                      <td style={{ fontSize: 12 }}>{c.published_at ? new Date(c.published_at).toLocaleDateString() : '—'}</td>
                      <td style={{ maxWidth: 380 }}>{c.title}</td>
                      <td><button type="button" className="btn-secondary" onClick={() => openCveDetail(c.cve_id)}>Detail</button></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Finding / Priority</th>
                  <th>CVE ID</th>
                  <th>Package</th>
                  <th>Version</th>
                  <th>Classification</th>
                  <th>CVSS / KEV</th>
                  <th>Detected</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {items.map((m) => {
                  const altCvss = Object.entries(m.cvss_details || {})
                    .filter(([v, info]: [string, any]) => v !== m.cvss_version && info?.score != null);
                  return (
                    <tr key={m.match_id}>
                      <td>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>FND-{m.match_id}</div>
                        <span className={`badge badge-${m.priority_level.toLowerCase()}`}>
                          {m.priority_level} ({m.risk_score})
                        </span>
                      </td>
                      <td><strong>{m.cve_id}</strong></td>
                      <td>{m.technology_name}</td>
                      <td>
                        <code>{m.installed_version || 'UNKNOWN'}</code>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{m.version_status}</div>
                      </td>
                      <td><span className="badge badge-info">{m.match_classification}</span></td>
                      <td>
                        <div>
                          {m.cvss_score != null
                            ? `${m.cvss_score}${m.cvss_version ? ` (v${m.cvss_version})` : ''}`
                            : 'N/A'}{' '}
                          {m.is_kev && <span className="badge badge-critical">KEV</span>}
                          {m.cvss_provenance?.overall_status && (
                            <span
                              className={`badge ${provenanceBadgeClass(m.cvss_provenance.overall_status)}`}
                              style={{ marginLeft: 4, fontSize: 10 }}
                              title={provenanceLabel(m.cvss_provenance.overall_status)}
                            >
                              {m.cvss_provenance.overall_status}
                            </span>
                          )}
                          {m.cvss_provenance?.has_conflict && (
                            <span className="badge badge-critical" style={{ marginLeft: 4, fontSize: 10 }}>
                              CONFLICTED
                            </span>
                          )}
                        </div>
                        {m.cvss_provenance?.has_conflict && (
                          <div style={{ fontSize: 10, color: '#f97316' }}>
                            Conflict: {summarizeConflictingMetrics(m.cvss_metrics)}
                          </div>
                        )}
                        {altCvss.length > 0 && (
                          <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                            {altCvss.map(([v, info]: [string, any]) => `v${v}: ${info.score}`).join(' | ')}
                          </div>
                        )}
                      </td>
                      <td style={{ fontSize: 12 }}>{m.detected_at ? new Date(m.detected_at).toLocaleDateString() : '—'}</td>
                      <td>
                        <button type="button" className="btn-secondary" onClick={() => setSelectedEvidence(m)}>Inspect</button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 14 }}>
          <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Page {page} of {Math.max(1, Math.ceil(total / 40))}</span>
          <div className="controls">
            <button type="button" className="btn-secondary" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
            <button type="button" className="btn-secondary" disabled={page * 40 >= total} onClick={() => setPage(page + 1)}>Next</button>
          </div>
        </div>
      </div>

      {mode === 'cves' && cveDetail && (
        <div className="panel" style={{ alignSelf: 'start' }}>
          <div className="panel-header">
            <h4 className="panel-title">{cveDetail.cve_id}</h4>
            <button type="button" className="btn-secondary" onClick={() => setCveDetail(null)}>Close</button>
          </div>
          <p style={{ fontSize: 13 }}>{cveDetail.description || cveDetail.title}</p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
            <div>
              <strong>Status:</strong> {cveDetail.record_status || 'ACTIVE'} | <strong>Severity:</strong> {cveDetail.severity} |{' '}
              <strong>Primary CVSS:</strong>{' '}
              {cveDetail.cvss_score != null
                ? `${cveDetail.cvss_score}${cveDetail.cvss_version ? ` (v${cveDetail.cvss_version})` : ''}`
                : 'N/A'}{' '}
              ({cveDetail.cvss_vector || 'N/A'}){' '}
              {cveDetail.cvss_provenance?.overall_status && (
                <span className={`badge ${provenanceBadgeClass(cveDetail.cvss_provenance.overall_status)}`}>
                  {provenanceLabel(cveDetail.cvss_provenance.overall_status)}
                </span>
              )}
            </div>
            {cveDetail.cvss_provenance?.has_conflict && (
              <div className="banner-warn" style={{ margin: '4px 0', fontSize: 12 }}>
                Source CVSS Disagreement: {summarizeConflictingMetrics(cveDetail.cvss_metrics)}
              </div>
            )}
            {cveDetail.cvss_metrics?.length > 0 && (
              <div style={{ marginTop: 4, marginBottom: 4 }}>
                <strong>Multi-Version CVSS Scores</strong>{' '}
                {cveDetail.cvss_display_policy && (
                  <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>({cveDetail.cvss_display_policy})</span>
                )}
                <div className="table-wrap" style={{ marginTop: 4 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>Version</th>
                        <th>Score</th>
                        <th>Severity</th>
                        <th>Source</th>
                        <th>Provenance</th>
                        <th>Vector</th>
                      </tr>
                    </thead>
                    <tbody>
                      {cveDetail.cvss_metrics.map((cm: any, idx: number) => (
                        <tr key={idx}>
                          <td>
                            <strong>v{cm.cvss_version}</strong>
                            {cm.is_primary_display && ' ★'}
                          </td>
                          <td>{cm.score ?? '—'}</td>
                          <td>{cm.severity}</td>
                          <td>{cm.source} ({cm.metric_type})</td>
                          <td>
                            <span
                              className={`badge ${provenanceBadgeClass(cm.provenance_status)}`}
                              title={cm.provenance_reason || ''}
                            >
                              {provenanceLabel(cm.provenance_status)}
                            </span>
                            {cm.consistency_status && cm.consistency_status !== 'NOT_COMPARABLE' && (
                              <span
                                className={`badge ${consistencyBadgeClass(cm.consistency_status)}`}
                                style={{ marginLeft: 4 }}
                              >
                                {consistencyLabel(cm.consistency_status)}
                              </span>
                            )}
                            {cm.provenance_reason && (
                              <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 2 }}>{cm.provenance_reason}</div>
                            )}
                          </td>
                          <td style={{ fontSize: 11 }}><code>{cm.vector || 'N/A'}</code></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
            <div><strong>CWE:</strong> {cveDetail.cwe_id || 'N/A'} | <strong>EPSS:</strong> {cveDetail.epss_score ?? 'N/A'}</div>
            <div><strong>CISA KEV:</strong> {cveDetail.is_kev ? `Yes (Added: ${cveDetail.kev_date_added || 'N/A'} | Due: ${cveDetail.kev_due_date || 'N/A'})` : 'No'}</div>
            <div><strong>Sources:</strong> {(cveDetail.source_names || [cveDetail.primary_source_name]).join(', ')}</div>
            {cveDetail.advisory_ids?.length > 0 && (
              <div><strong>Advisory IDs:</strong> {cveDetail.advisory_ids.join(', ')}</div>
            )}
            <div>
              <strong>Published:</strong> {cveDetail.published_at ? new Date(cveDetail.published_at).toLocaleString() : 'N/A'} |{' '}
              <strong>Modified:</strong> {cveDetail.last_modified_at ? new Date(cveDetail.last_modified_at).toLocaleString() : 'N/A'}
            </div>
            <div>
              <strong>First Seen:</strong> {cveDetail.first_seen_at ? new Date(cveDetail.first_seen_at).toLocaleString() : 'N/A'} |{' '}
              <strong>Last Ingested:</strong> {cveDetail.last_ingested_at ? new Date(cveDetail.last_ingested_at).toLocaleString() : 'N/A'}
            </div>
          </div>
          {cveDetail.affected_products?.length > 0 && (
            <div style={{ marginTop: 12 }}>
              <strong style={{ fontSize: 12 }}>Affected Products & Version Ranges:</strong>
              <ul style={{ fontSize: 12, paddingLeft: 18 }}>
                {cveDetail.affected_products.slice(0, 10).map((ap: any, idx: number) => (
                  <li key={idx}>
                    <code>{ap.package_name || ap.product}</code> ({ap.ecosystem})
                    {ap.version_end_excluding ? ` < ${ap.version_end_excluding}` : ''}
                    {ap.fixed_version ? ` | Fixed: ${ap.fixed_version}` : ''}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {cveDetail.references?.length > 0 && (
            <div style={{ marginTop: 10 }}>
              <strong style={{ fontSize: 12 }}>References:</strong>
              <ul style={{ fontSize: 11, paddingLeft: 18, wordBreak: 'break-all' }}>
                {cveDetail.references
                  .filter((url: string) => isSafeHttpUrl(url))
                  .slice(0, 6)
                  .map((url: string, idx: number) => (
                    <li key={idx}><a href={url} target="_blank" rel="noopener noreferrer">{url}</a></li>
                  ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {mode === 'findings' && selectedEvidence && (
        <div className="panel" style={{ alignSelf: 'start' }}>
          <div className="panel-header">
            <h4 className="panel-title">Finding FND-{selectedEvidence.match_id}: {selectedEvidence.cve_id}</h4>
            <button type="button" className="btn-secondary" onClick={() => setSelectedEvidence(null)}>Close</button>
          </div>
          <p style={{ fontSize: 13 }}><strong>Package:</strong> {selectedEvidence.technology_name} (<code>{selectedEvidence.installed_version || 'UNKNOWN'}</code>)</p>
          <p style={{ fontSize: 13 }}><strong>Match Rationale:</strong> {selectedEvidence.rationale}</p>
          <p style={{ fontSize: 13 }}><strong>Risk Rationale:</strong> {selectedEvidence.risk_rationale}</p>
          {selectedEvidence.cvss_provenance?.overall_status && (
            <p style={{ fontSize: 12 }}>
              <strong>CVSS Provenance:</strong>{' '}
              <span className={`badge ${provenanceBadgeClass(selectedEvidence.cvss_provenance.overall_status)}`}>
                {provenanceLabel(selectedEvidence.cvss_provenance.overall_status)}
              </span>
              {selectedEvidence.cvss_provenance.has_conflict && (
                <span style={{ marginLeft: 8, color: '#f97316' }}>
                  {summarizeConflictingMetrics(selectedEvidence.cvss_metrics)}
                </span>
              )}
            </p>
          )}
          {selectedEvidence.cvss_metrics?.length > 0 && (
            <ul style={{ fontSize: 11, paddingLeft: 18, marginBottom: 8 }}>
              {selectedEvidence.cvss_metrics.map((cm: any, idx: number) => (
                <li key={idx}>
                  v{cm.cvss_version}: {cm.score ?? 'N/A'} ({cm.severity}) · {cm.source} ·{' '}
                  <strong>{provenanceLabel(cm.provenance_status)}</strong>
                  {cm.consistency_status && cm.consistency_status !== 'NOT_COMPARABLE' ? ` (${consistencyLabel(cm.consistency_status)})` : ''}
                  {cm.provenance_reason ? ` — ${cm.provenance_reason}` : ''}
                </li>
              ))}
            </ul>
          )}
          <p style={{ fontSize: 12, color: '#22c55e' }}>
            <strong>Evidence Available:</strong> {(selectedEvidence.evidence?.evidence_available || []).join(', ') || 'None'}
          </p>
          <p style={{ fontSize: 12, color: '#eab308' }}>
            <strong>Evidence Missing:</strong> {(selectedEvidence.evidence?.evidence_missing || []).join(', ') || 'None'}
          </p>
          <pre style={{ fontSize: 11, overflowX: 'auto', background: 'var(--code-bg)', padding: 10, borderRadius: 8, border: '1px solid var(--border)' }}>
            {JSON.stringify(selectedEvidence.evidence, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
