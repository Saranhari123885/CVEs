export type NavSection =
  | 'overview'
  | 'inventory'
  | 'cves'
  | 'findings'
  | 'alerts'
  | 'notifications'
  | 'users'
  | 'roles'
  | 'audit'
  | 'health'
  | 'settings';

export interface AuthUser {
  id: number;
  username: string;
  employee_id?: string | null;
  full_name?: string | null;
  email?: string | null;
  department?: string | null;
  designation?: string | null;
  phone_number?: string | null;
  reporting_manager?: string | null;
  description?: string | null;
  role: string;
  role_display_name?: string;
  account_status: string;
  is_active: boolean;
  must_change_password: boolean;
  requires_password_change?: boolean;
  last_login_at?: string | null;
  created_at?: string | null;
  permissions: string[];
}

export interface OverviewData {
  metrics: {
    total_inventory_entries: number;
    unique_normalized_packages: number;
    cves_collected: number;
    cve_records_count?: number;
    advisory_records_count?: number;
    kev_catalog_count: number;
    total_matched_findings: number;
    potential_matches: number;
    confirmed_affected_packages: number;
    related_matches: number;
    unknown_matches: number;
    kev_matches: number;
    critical_alerts: number;
    high_alerts: number;
    open_findings: number;
    resolved_findings: number;
    new_findings_today: number;
    pending_investigations: number;
    notifications_sent: number;
    failed_notifications: number;
    source_sync_failures?: number;
    last_successful_sync: string | null;
    last_inventory_update: string | null;
  };
  data_quality: {
    versions_unknown: number;
    versions_embedded_in_name: number;
    versions_explicit_verified: number;
    os_verified_profiles: number;
    os_unverified_clues: number;
    asset_criticality_status: string;
    exposure_status: string;
  };
  category_breakdown: { category: string; count: number }[];
  priority_breakdown: Record<string, number>;
  severity_breakdown: Record<string, number>;
  cvss_distribution: Record<string, number>;
  vulnerability_trend: { date: string; count: number }[];
  top_affected_technologies: { technology: string; version_status: string; finding_count: number }[];
  sources_summary: {
    name: string;
    display_name: string;
    status: string;
    last_successful_sync: string | null;
    last_attempted_sync?: string | null;
    next_sync_at?: string | null;
    records_collected: number;
    retrieved_count?: number;
    inserted_count?: number;
    updated_count?: number;
    failed_count?: number;
    backfill_status?: string;
    backfill_processed?: number;
    backfill_total?: number | null;
    last_error?: string | null;
  }[];
}
