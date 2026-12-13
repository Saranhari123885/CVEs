import { describe, expect, it } from 'vitest';
import {
  consistencyBadgeClass,
  consistencyLabel,
  provenanceBadgeClass,
  provenanceLabel,
  summarizeConflictingMetrics,
} from './cvssProvenance';

describe('cvssProvenance helpers', () => {
  it('maps each provenance and consistency class to distinct badge styles and labels', () => {
    expect(provenanceBadgeClass('VERIFIED')).toBe('badge-ok');
    expect(provenanceLabel('VERIFIED')).toBe('Verified');

    expect(provenanceBadgeClass('CONFLICTED')).toBe('badge-critical');
    expect(provenanceLabel('CONFLICTED')).toBe('Conflicted');

    expect(provenanceBadgeClass('INFERRED')).toBe('badge-medium');
    expect(provenanceLabel('INFERRED')).toBe('Inferred (Historical)');

    expect(provenanceBadgeClass('UNKNOWN')).toBe('badge-unknown');
    expect(provenanceLabel('UNKNOWN')).toBe('Unknown Provenance');

    expect(consistencyBadgeClass('CONFLICTED')).toBe('badge-critical');
    expect(consistencyLabel('CONFLICTED')).toBe('Conflicted');
    expect(consistencyBadgeClass('CONSISTENT')).toBe('badge-ok');
    expect(consistencyLabel('CONSISTENT')).toBe('Consistent');
  });

  it('summarizes orthogonal VERIFIED + CONFLICTED source scores without dropping sources', () => {
    const msg = summarizeConflictingMetrics([
      {
        cvss_version: '3.1',
        score: 9.8,
        severity: 'CRITICAL',
        source: 'NVD',
        metric_type: 'Secondary',
        provenance_status: 'VERIFIED',
        consistency_status: 'CONFLICTED',
      },
      {
        cvss_version: '3.1',
        score: 7.5,
        severity: 'HIGH',
        source: 'REDHAT_RHSA',
        metric_type: 'Vendor',
        provenance_status: 'VERIFIED',
        consistency_status: 'CONFLICTED',
      },
      {
        cvss_version: '4.0',
        score: 9.3,
        severity: 'CRITICAL',
        source: 'NVD',
        metric_type: 'Secondary',
        provenance_status: 'VERIFIED',
        consistency_status: 'CONSISTENT',
      },
    ]);
    expect(msg).toContain('NVD v3.1: 9.8');
    expect(msg).toContain('REDHAT_RHSA v3.1: 7.5');
    expect(msg).not.toContain('9.3');
  });
});
