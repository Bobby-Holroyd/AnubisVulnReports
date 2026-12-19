export type Role = 'admin' | 'user'

export interface Tag {
  slug: string
  type: string
  name: string
}

export interface User {
  id: number
  username: string
  display_name: string
  role: Role
  is_active: boolean
  tags: Tag[]
  last_login_at: string | null
  csrf_token?: string
}

export interface Acceptance {
  id: number
  reason: string
  owner: string
  accepted_by: string
  accepted_at: string
  expires_at: string
  revoked_at: string | null
  revoked_by: string | null
  active: boolean
}

export interface Asset {
  id: number
  hostname: string
  ip_address: string | null
  os_family: string
  os_name: string
  os_version: string
  department: string | null
  environment: string | null
  tags: string[]
  classification_source: string | null
  inventory_source: string | null
  classified_at: string | null
  last_seen_at: string | null
  created_at: string
  updated_at: string
  classified: boolean
  counts?: { open: number; accepted: number; resolved: number }
}

export interface ThreatMatch {
  actor_key: string
  actor_name: string
  actor_type: string
  confidence: string
  mapping_title: string
  source_name: string
  source_url: string
  published_date: string | null
  retrieved_at: string | null
  targeting_evidence: Array<{
    title: string
    source_name: string
    source_url: string
    published_date: string | null
    retrieved_at: string | null
  }>
}

export interface Vulnerability {
  id: number
  vuln_key: string
  plugin_id: string | number | null
  cve: string | null
  name: string
  family: string
  severity: number
  synopsis: string | null
  description: string | null
  solution: string | null
  cvss_score: number | null
  cvss_version: string | null
  cvss_vector: string | null
  vpr_score: number | null
  vpr_band: string
  patch: {
    status: string
    kb: string | null
    url: string | null
    source: string | null
    checked_at: string | null
    details: Record<string, unknown> | null
  }
  kev: {
    listed: boolean
    date_added: string | null
    ransomware_use: string | null
    synced_at: string | null
  }
  threat: {
    flag: boolean
    as_of: string | null
    matches: ThreatMatch[]
  }
}

export interface Finding {
  id: number
  status: 'open' | 'accepted' | 'resolved'
  first_seen_at: string
  last_seen_at: string
  resolved_at: string | null
  created_at: string
  updated_at: string
  asset: Asset
  vulnerability: Vulnerability
  acceptance: Acceptance | null
  acceptance_history: Acceptance[]
}

export interface Paged<T> {
  items: T[]
  total: number
  page: number
  page_size: number
  pages: number
}

export interface FindingFilters {
  date_from?: string
  date_to?: string
  department?: string
  environment?: string
  vpr_band?: string
  cvss_min?: string
  cvss_max?: string
  patch_status?: string
  threat_flag?: '' | 'true' | 'false'
  kev?: '' | 'true' | 'false'
  status?: string
  q?: string
  asset_id?: string
}

export interface MetricsSummary {
  total_findings: number
  status_counts: Record<string, number>
  open_total: number
  accepted_total: number
  resolved_total: number
  open_by_band: Record<string, number>
  open_by_department: Record<string, number>
  open_by_environment: Record<string, number>
  patch_status_open: Record<string, number>
  threat_open: number
  kev_open: number
  cvss_high_open: number
  mttr: { resolved_count: number; mean_days: number | null; median_days: number | null }
  top_assets: Array<{
    asset_id: number
    hostname: string
    department: string
    environment: string
    open_count: number
    critical_count: number
    high_count: number
    highest_vpr: number | null
    highest_band: string
  }>
  top_vulnerabilities: Array<{
    cve: string | null
    plugin_id: string | number | null
    name: string
    vpr_band: string
    vpr_score: number | null
    cvss_score: number | null
    patch_status: string
    threat_flag: boolean
    kev: boolean
    open_count: number
  }>
  generated_at?: string
}

export interface IngestionItem {
  id: number
  source_ref: string
  display_name: string
  checksum: string | null
  scan_id: number | null
  status: string
  error_message: string | null
  created_at: string
}

export interface IngestionRun {
  id: number
  mode: string
  date_from: string | null
  date_to: string | null
  status: string
  started_at: string
  finished_at: string | null
  requested_by: string | null
  total_items: number
  imported_scans: number
  skipped_scans: number
  failed_scans: number
  findings_seen: number
  new_findings: number
  resolved_findings: number
  error_message: string | null
  retry_of_run_id: number | null
  items?: IngestionItem[]
}

export interface AuditEntry {
  id: number
  created_at: string
  actor_username: string | null
  action: string
  entity_type: string | null
  entity_id: string | null
  details: Record<string, unknown> | null
  ip_address: string | null
  user_agent: string | null
}

export interface Meta {
  app_name: string
  version: string
  departments: string[]
  environments: string[]
  vpr_bands: string[]
  patch_statuses: string[]
  intel: {
    watchlist: {
      version: string
      updated_at: string
      next_review_due: string | null
      review_overdue: boolean
      actors_in_file: number
      mappings_in_file: number
    } | null
    actors_loaded: number
    mappings_loaded: number
    evidence_loaded: number
    kev_entries: number
    kev_synced_at: string | null
  }
  capabilities: { acceptance_workflow: boolean; reports: boolean; audit_log: boolean }
}

export interface WatchlistActor {
  key: string
  name: string
  actor_type: string
  confidence: string
  aliases: string[]
  summary: string
  targeting_evidence: Array<{
    title: string
    source_name: string
    source_url: string
    published_date: string | null
    retrieved_at: string | null
    excerpt: string | null
  }>
  cve_mappings: Array<{
    cve: string
    title: string
    source_name: string
    source_url: string
    published_date: string | null
    retrieved_at: string | null
    confidence: string
  }>
}

export interface Watchlist {
  name: string
  sector: string
  version: string | null
  updated_at: string | null
  next_review_due: string | null
  review_overdue: boolean
  actor_count: number
  mapping_count: number
  flagged_cves: string[]
  actors: WatchlistActor[]
  notes: string[]
}
