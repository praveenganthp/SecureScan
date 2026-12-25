export type UserRole =
  | 'super_admin'
  | 'org_admin'
  | 'security_engineer'
  | 'developer'
  | 'auditor';

export type ProjectEnvironment = 'development' | 'staging' | 'production';

export type AuthMethod =
  | 'none'
  | 'form'
  | 'cookie'
  | 'bearer'
  | 'headers'
  | 'api'
  | 'assisted';

export type ScanProfile =
  | 'passive'
  | 'baseline'
  | 'standard'
  | 'comprehensive'
  | 'api'
  | 'custom';

export type ScanStatus =
  | 'created'
  | 'validating_target'
  | 'initializing'
  | 'authenticating'
  | 'discovering'
  | 'crawling'
  | 'passive_scanning'
  | 'active_scanning'
  | 'analyzing'
  | 'generating_report'
  | 'completed'
  | 'failed'
  | 'cancelled';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';
export type Confidence = 'high' | 'medium' | 'low';
export type ValidationStatus =
  | 'confirmed'
  | 'potential'
  | 'false_positive'
  | 'needs_manual_review'
  | 'accepted_risk'
  | 'fixed'
  | 'reopened';

export type FindingSource = 'dast' | 'api' | 'custom' | 'sast' | 'sca';
export type ReportFormat = 'pdf' | 'html' | 'csv' | 'json';

export interface User {
  id: string;
  organization_id: string;
  organization_name: string;
  email: string;
  full_name: string;
  role: UserRole;
  timezone: string;
  is_active: boolean;
  last_login_at?: string | null;
  created_at: string;
}

export interface Project {
  id: string;
  organization_id: string;
  owner_id?: string | null;
  owner_name?: string | null;
  name: string;
  description?: string | null;
  environment: ProjectEnvironment;
  target_domains: string[];
  authorized_scope_summary?: string | null;
  is_archived: boolean;
  last_scan_at?: string | null;
  created_at: string;
  updated_at: string;
  scan_count: number;
  open_vulnerabilities_count: number;
}

export interface AuthProfile {
  id: string;
  project_id: string;
  name: string;
  auth_method: AuthMethod;
  login_url?: string | null;
  username_selector?: string | null;
  password_selector?: string | null;
  submit_selector?: string | null;
  success_indicator?: string | null;
  logged_out_indicator?: string | null;
  post_login_url?: string | null;
  has_credentials: boolean;
  created_at: string;
  updated_at: string;
}

export interface TargetValidationResult {
  valid: boolean;
  normalized_url?: string | null;
  scheme?: string | null;
  hostname?: string | null;
  port?: number | null;
  resolved_ips: string[];
  is_local_target: boolean;
  redirect_destination?: string | null;
  reachable?: boolean | null;
  http_status?: number | null;
  errors: string[];
  warnings: string[];
}

export interface ScanJob {
  id: string;
  organization_id: string;
  project_id: string;
  project_name?: string | null;
  name: string;
  description?: string | null;
  target_url: string;
  scan_profile: ScanProfile;
  status: ScanStatus;
  current_stage: string;
  current_scanner?: string | null;
  current_url?: string | null;
  progress_percent: number;
  cancellation_requested: boolean;
  pages_discovered: number;
  pages_queued?: number;
  pages_visited?: number;
  pages_crawled: number;
  pages_tested: number;
  pages_failed: number;
  pages_skipped: number;
  endpoints_discovered: number;
  endpoints_tested: number;
  forms_discovered: number;
  inputs_discovered: number;
  passive_alerts_count: number;
  active_findings_count: number;
  risk_score: number;
  discovery_coverage_json?: Record<string, unknown>;
  tool_versions: Record<string, string>;
  limitations: Array<{ scanner: string; reason: string; impact: string }>;
  auth_verified?: boolean | null;
  error_message?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
  findings_summary: Record<string, number>;
}

export interface ScanProgress {
  scan_id: string;
  status: ScanStatus;
  current_stage: string;
  current_scanner?: string | null;
  current_url?: string | null;
  progress_percent: number;
  pages_discovered: number;
  pages_queued?: number;
  pages_visited?: number;
  pages_crawled: number;
  pages_tested: number;
  pages_failed: number;
  pages_skipped: number;
  endpoints_discovered: number;
  endpoints_tested: number;
  passive_alerts_count: number;
  active_findings_count: number;
  elapsed_seconds: number;
  discovery_coverage_json?: Record<string, unknown>;
  stages: Array<{
    id: string;
    stage_name: string;
    status: string;
    details?: string | null;
    started_at?: string | null;
    completed_at?: string | null;
  }>;
  recent_logs: Array<{
    id: string;
    level: string;
    stage: string;
    message: string;
    created_at: string;
  }>;
  limitations: Array<{ scanner: string; reason: string; impact: string }>;
  error_message?: string | null;
}

export interface DiscoveredPage {
  id: string;
  url: string;
  normalized_url: string;
  status_code?: number | null;
  content_type?: string | null;
  title?: string | null;
  depth: number;
  authenticated: boolean;
  crawl_status: string;
  tested: boolean;
  forms_count: number;
  inputs_count: number;
  redirect_to?: string | null;
  error_reason?: string | null;
  discovered_at: string;
}

export interface DiscoveredEndpoint {
  id: string;
  url: string;
  path: string;
  http_method: string;
  source: string;
  parameters: Array<{ name?: string; in?: string; type?: string }>;
  request_content_type?: string | null;
  response_content_type?: string | null;
  status_code?: number | null;
  auth_required?: boolean | null;
  tested: boolean;
  discovered_at: string;
}

export interface Vulnerability {
  id: string;
  finding_key: string;
  project_id: string;
  project_name?: string | null;
  first_scan_id?: string | null;
  last_scan_id?: string | null;
  title: string;
  category: string;
  source_type: FindingSource;
  affected_url: string;
  http_method?: string | null;
  parameter?: string | null;
  cwe_id?: string | null;
  owasp_category?: string | null;
  wstg_id?: string | null;
  wstg_version?: string | null;
  asvs_id?: string | null;
  asvs_version?: string | null;
  cve_id?: string | null;
  cvss_score?: number | null;
  cvss_version?: string | null;
  risk_score: number;
  risk_breakdown_json?: {
    methodology?: string;
    final_score?: number;
    factors?: Record<string, number | string>;
    [key: string]: unknown;
  };
  severity: Severity;
  confidence: Confidence;
  validation_status: ValidationStatus;
  status_justification?: string | null;
  description: string;
  impact: string;
  remediation: string;
  references_list: string[];
  scanner_name: string;
  scanner_version?: string | null;
  retest_status?: string | null;
  occurrence_count: number;
  assigned_to?: string | null;
  assignee_name?: string | null;
  due_date?: string | null;
  remediation_notes?: string | null;
  first_discovered_at: string;
  last_observed_at: string;
}

export interface VulnerabilityDetail extends Vulnerability {
  evidence_items: Array<{
    id: string;
    sanitized_request?: string | null;
    sanitized_response?: string | null;
    poc_details?: string | null;
    scanner_evidence?: string | null;
    file_path?: string | null;
    line_number?: number | null;
    captured_at: string;
  }>;
  comments: Array<{
    id: string;
    author_id?: string | null;
    author_name?: string | null;
    body: string;
    created_at: string;
  }>;
  retests: Array<{
    id: string;
    previous_status: string;
    new_status: string;
    outcome: string;
    details?: string | null;
    tested_at: string;
  }>;
}

export interface ScanReport {
  id: string;
  report_identifier: string;
  project_id: string;
  project_name?: string | null;
  scan_id: string;
  title: string;
  report_format: ReportFormat;
  classification: string;
  file_size_bytes: number;
  summary_snapshot: Record<string, unknown>;
  created_at: string;
}

export interface DashboardSummary {
  total_projects: number;
  total_completed_scans: number;
  running_scans: number;
  total_discovered_urls: number;
  total_discovered_endpoints: number;
  severity_counts: Record<string, number>;
  confirmed_findings: number;
  potential_findings: number;
  open_vulnerabilities: number;
  fixed_vulnerabilities: number;
  average_risk_score: number;
  vulnerabilities_by_severity: Array<{ severity: string; key: string; count: number }>;
  vulnerability_trends: Array<{ date: string; critical: number; high: number; medium: number; low: number; total: number }>;
  findings_by_owasp: Array<{ category: string; count: number }>;
  scan_activity: Array<{ date: string; completed: number; failed: number; total: number }>;
  top_affected_projects: Array<{
    project_id: string;
    project_name: string;
    environment: string;
    open_count: number;
    critical_high_count: number;
  }>;
  recent_scans: Array<{
    id: string;
    name: string;
    project_id: string;
    project_name: string;
    target_domain: string;
    scan_date: string;
    scan_profile: string;
    status: ScanStatus;
    findings_count: number;
    risk_score: number;
  }>;
}

export interface StandardCoverage {
  id: string;
  requirement_id: string;
  standard_name: string;
  standard_version: string;
  description: string;
  applicable_test: string;
  execution_status: 'passed' | 'failed' | 'not_tested' | 'not_applicable' | 'needs_manual_review' | string;
  evidence?: string | null;
  result?: string | null;
}

export interface ScanPolicy {
  id: string;
  organization_id: string;
  project_id?: string | null;
  name: string;
  description?: string | null;
  scan_profile: ScanProfile;
  max_crawl_depth: number;
  max_pages: number;
  max_requests_per_second: number;
  allow_active_scanning: boolean;
  zap_ajax_spider: boolean;
  exclude_patterns: string[];
  created_at: string;
}

export interface ScheduledScan {
  id: string;
  organization_id: string;
  project_id: string;
  auth_profile_id?: string | null;
  policy_id?: string | null;
  name: string;
  target_url: string;
  environment: ProjectEnvironment;
  scan_profile: ScanProfile;
  cron_expression: string;
  allow_active_scanning: boolean;
  is_enabled: boolean;
  last_run_at?: string | null;
  next_run_at?: string | null;
  created_at: string;
}

export interface OrganizationSettings {
  id: string;
  name: string;
  slug: string;
  data_retention_days: number;
  critical_alert_email?: string | null;
  critical_alert_webhook_url?: string | null;
}

export interface ScannerHealthSummary {
  owasp_zap: { available: boolean; version?: string; base_url?: string; error?: string };
  semgrep: { available: boolean; version?: string; error?: string };
  pip_audit: { available: boolean; version?: string; error?: string };
  npm_audit: { available: boolean; version?: string; error?: string };
  redis: { available: boolean };
  celery_workers: { available: boolean; workers: string[] };
}

export interface ProjectMember {
  id: string;
  project_id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: UserRole;
  created_at: string;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}
