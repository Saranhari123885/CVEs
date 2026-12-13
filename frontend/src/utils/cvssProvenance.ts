export type CvssProvenanceStatus = 'VERIFIED' | 'INFERRED' | 'UNKNOWN' | 'CONFLICTED';
export type CvssConsistencyStatus = 'CONSISTENT' | 'CONFLICTED' | 'NOT_COMPARABLE';

export interface CvssMetricItem {
  cvss_version: string;
  score: number | null;
  severity: string;
  vector?: string | null;
  source: string;
  metric_type: string;
  provenance_status?: CvssProvenanceStatus | string;
  consistency_status?: CvssConsistencyStatus | string;
  provenance_reason?: string | null;
  is_primary_display?: boolean;
}

export interface CvssProvenanceSummary {
  overall_status?: CvssProvenanceStatus | string;
  consistency_status?: CvssConsistencyStatus | string;
  selected_provenance?: CvssProvenanceStatus | string | null;
  selected_consistency?: CvssConsistencyStatus | string | null;
  has_conflict?: boolean;
  conflicting_versions?: string[];
  counts?: Record<string, number>;
  consistency_counts?: Record<string, number>;
}

export function provenanceBadgeClass(status?: string | null): string {
  const s = (status || '').toUpperCase();
  if (s === 'VERIFIED') return 'badge-ok';
  if (s === 'CONFLICTED') return 'badge-critical';
  if (s === 'INFERRED') return 'badge-medium';
  return 'badge-unknown';
}

export function provenanceLabel(status?: string | null): string {
  const s = (status || '').toUpperCase();
  if (s === 'VERIFIED') return 'Verified';
  if (s === 'CONFLICTED') return 'Conflicted';
  if (s === 'INFERRED') return 'Inferred (Historical)';
  return 'Unknown Provenance';
}

export function consistencyBadgeClass(status?: string | null): string {
  const s = (status || '').toUpperCase();
  if (s === 'CONFLICTED') return 'badge-critical';
  if (s === 'CONSISTENT') return 'badge-ok';
  return 'badge-unknown';
}

export function consistencyLabel(status?: string | null): string {
  const s = (status || '').toUpperCase();
  if (s === 'CONFLICTED') return 'Conflicted';
  if (s === 'CONSISTENT') return 'Consistent';
  return 'Not Comparable';
}

export function summarizeConflictingMetrics(metrics?: CvssMetricItem[] | null): string {
  if (!metrics || metrics.length === 0) return '';
  const conflicted = metrics.filter(
    (m) =>
      ((m.consistency_status || '').toUpperCase() === 'CONFLICTED' ||
        (m.provenance_status || '').toUpperCase() === 'CONFLICTED') &&
      m.score != null
  );
  if (conflicted.length === 0) return '';
  return conflicted.map((m) => `${m.source} v${m.cvss_version}: ${m.score}`).join(' vs ');
}
