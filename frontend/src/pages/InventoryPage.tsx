import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch, downloadCsv, hasPermission } from '../api/client';

export const InventoryPage: React.FC = () => {
  const [items, setItems] = useState<any[]>([]);
  const [imports, setImports] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');
  const [category, setCategory] = useState('');
  const [versionStatus, setVersionStatus] = useState('');
  const [sortBy, setSortBy] = useState('original_name');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [importMode, setImportMode] = useState<'partial_update' | 'complete_snapshot'>('partial_update');
  const [categories, setCategories] = useState<any[]>([]);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadMsg, setUploadMsg] = useState('');
  const [errMsg, setErrMsg] = useState('');
  const [selectedPkg, setSelectedPkg] = useState<any | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setErrMsg('');
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: '40',
        sort_by: sortBy,
        sort_dir: sortDir,
      });
      if (appliedSearch) params.set('search', appliedSearch);
      if (category) params.set('category', category);
      if (versionStatus) params.set('version_status', versionStatus);
      const [res, imps] = await Promise.all([
        apiFetch(`/inventory/technologies?${params.toString()}`),
        apiFetch('/inventory/imports'),
      ]);
      setItems(res.items);
      setTotal(res.total);
      setImports(imps);
    } catch (err: any) {
      setErrMsg(err.message || 'Failed to load inventory');
    } finally {
      setLoading(false);
    }
  }, [appliedSearch, category, page, sortBy, sortDir, versionStatus]);

  useEffect(() => {
    apiFetch('/inventory/categories').then(setCategories).catch(() => {});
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

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setUploadMsg('');
    try {
      const fd = new FormData();
      fd.append('file', file);
      const res = await apiFetch(`/inventory/import?import_mode=${importMode}`, { method: 'POST', body: fd });
      setUploadMsg(
        `Imported ${res.source_name} (${res.import_mode}): ${res.unique_technologies_added} added, ${res.unique_technologies_updated} updated, ${res.duplicate_rows_skipped} duplicates skipped, ${res.invalid_rows_skipped} invalid skipped.`
      );
      load();
    } catch (err: any) {
      setUploadMsg(`Import error: ${err.message}`);
    } finally {
      e.target.value = '';
      setUploading(false);
    }
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: selectedPkg ? '1.4fr 1fr' : '1fr', gap: 18 }}>
      <div>
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Technology Inventory ({total.toLocaleString()} packages)</h3>
            <div className="controls">
              <input
                placeholder="Search package, vendor..."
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
              <select value={category} onChange={(e) => { setPage(1); setCategory(e.target.value); }}>
                <option value="">All Categories</option>
                {categories.map((c) => <option key={c.id} value={c.name}>{c.name}</option>)}
              </select>
              <select value={versionStatus} onChange={(e) => { setPage(1); setVersionStatus(e.target.value); }}>
                <option value="">All Version States</option>
                <option value="UNKNOWN">UNKNOWN</option>
                <option value="IMPORTED_NAME_ONLY">IMPORTED_NAME_ONLY</option>
                <option value="EMBEDDED_IN_NAME">EMBEDDED_IN_NAME</option>
                <option value="EXPLICIT_VERIFIED">EXPLICIT_VERIFIED</option>
                <option value="STALE">STALE</option>
              </select>
              <select value={sortBy} onChange={(e) => setSortBy(e.target.value)}>
                <option value="original_name">Sort: Package</option>
                <option value="vendor">Sort: Vendor</option>
                <option value="installed_version">Sort: Version</option>
                <option value="confidence">Sort: Confidence</option>
              </select>
              <button type="button" className="btn-secondary" onClick={() => setSortDir(sortDir === 'asc' ? 'desc' : 'asc')}>
                {sortDir === 'asc' ? 'Asc' : 'Desc'}
              </button>
              <button type="button" className="btn-secondary" onClick={() => { if (page === 1 && appliedSearch === search) load(); else { setAppliedSearch(search); setPage(1); } }}>Search</button>
              <button type="button" className="btn-secondary" onClick={() => downloadCsv('/inventory/export.csv', 'techstack_inventory.csv').catch((err: any) => setErrMsg(err.message || 'Export failed'))}>Export CSV</button>
              {hasPermission('inventory.manage') && (
                <>
                  <select value={importMode} onChange={(e) => setImportMode(e.target.value as any)} title="Upload reconciliation mode">
                    <option value="partial_update">Partial / Host Upload</option>
                    <option value="complete_snapshot">Complete Snapshot</option>
                  </select>
                  <label className="btn" style={{ cursor: 'pointer' }}>
                    {uploading ? 'Importing...' : 'Import File'}
                    <input type="file" accept=".txt,.csv,.xlsx,.json" hidden onChange={handleUpload} />
                  </label>
                </>
              )}
            </div>
          </div>

          {uploadMsg && <div className="banner-warn">{uploadMsg}</div>}
          {errMsg && <div className="banner-warn">{errMsg}</div>}
          {loading && <p style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Loading inventory...</p>}

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Package Name</th>
                  <th>Version & Confidence</th>
                  <th>Ecosystem / OS</th>
                  <th>Source & Collected</th>
                  <th>Match Status</th>
                  <th>CVEs</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {items.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <strong>{t.original_name}</strong>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{t.category} | Vendor: {t.vendor}</div>
                    </td>
                    <td>
                      <span className={`badge ${t.version_status === 'EXPLICIT_VERIFIED' ? 'badge-ok' : t.version_status === 'EMBEDDED_IN_NAME' ? 'badge-info' : t.version_status === 'STALE' ? 'badge-medium' : 'badge-unknown'}`}>
                        {t.installed_version || 'UNKNOWN'}
                      </span>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        {t.version_status} ({Math.round(t.classification_confidence * 100)}%)
                      </div>
                    </td>
                    <td>
                      <div>{t.package_ecosystem || 'UNKNOWN'}</div>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        OS: {t.os_clue || 'UNKNOWN'} {t.os_release && t.os_release !== 'UNKNOWN' ? `(${t.os_release})` : ''}
                      </div>
                    </td>
                    <td style={{ fontSize: 12 }}>
                      <div>{t.inventory_source || 'N/A'}</div>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        {t.collection_timestamp ? new Date(t.collection_timestamp).toLocaleDateString() : '—'}
                      </div>
                    </td>
                    <td>
                      <span className={`badge ${t.matching_status === 'MATCHED' ? 'badge-high' : 'badge-info'}`}>
                        {t.matching_status || 'NO_MATCHES'}
                      </span>
                    </td>
                    <td><strong>{t.related_cve_count ?? 0}</strong></td>
                    <td>
                      <button type="button" className="btn-secondary" onClick={() => setSelectedPkg(t)}>View</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 14 }}>
            <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Page {page} of {Math.max(1, Math.ceil(total / 40))}</span>
            <div className="controls">
              <button type="button" className="btn-secondary" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
              <button type="button" className="btn-secondary" disabled={page * 40 >= total} onClick={() => setPage(page + 1)}>Next</button>
            </div>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header"><h3 className="panel-title">Import History ({imports.length})</h3></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Source</th><th>Mode</th><th>Raw Rows</th><th>Added</th><th>Updated</th><th>Dup/Invalid</th><th>Imported By</th><th>Date</th></tr></thead>
              <tbody>
                {imports.map((i) => (
                  <tr key={i.id}>
                    <td>{i.source_name} ({i.source_format})</td>
                    <td><span className="badge badge-info">{i.import_mode}</span></td>
                    <td>{i.total_raw_rows}</td>
                    <td>{i.unique_technologies_added}</td>
                    <td>{i.unique_technologies_updated}</td>
                    <td>{i.duplicate_rows_skipped} / {i.invalid_rows_skipped}</td>
                    <td>{i.imported_by}</td>
                    <td>{new Date(i.imported_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {selectedPkg && (
        <div className="panel" style={{ alignSelf: 'start' }}>
          <div className="panel-header">
            <h4 className="panel-title">Package Detail: {selectedPkg.original_name}</h4>
            <button type="button" className="btn-secondary" onClick={() => setSelectedPkg(null)}>Close</button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 13 }}>
            <div><strong>Normalized Name:</strong> <code>{selectedPkg.normalized_name}</code></div>
            <div><strong>Package Family:</strong> {selectedPkg.package_family}</div>
            <div><strong>Installed Version:</strong> <code>{selectedPkg.installed_version || 'UNKNOWN'}</code> ({selectedPkg.version_status})</div>
            <div><strong>Ecosystem:</strong> {selectedPkg.package_ecosystem}</div>
            <div><strong>Category / Role:</strong> {selectedPkg.category} / {selectedPkg.package_role}</div>
            <div><strong>Vendor / Product:</strong> {selectedPkg.vendor} / {selectedPkg.product}</div>
            <div><strong>OS Clue / Release:</strong> {selectedPkg.os_clue} / {selectedPkg.os_release}</div>
            <div><strong>Related CVE Count:</strong> {selectedPkg.related_cve_count ?? 0}</div>
            <div><strong>Classification Confidence:</strong> {Math.round(selectedPkg.classification_confidence * 100)}%</div>
            <div><strong>Rationale:</strong> {selectedPkg.classification_rationale}</div>
          </div>
        </div>
      )}
    </div>
  );
};
