import axios from 'axios';
import { useAppStore } from '../app/store';
import type {
  AuthProfile,
  DashboardSummary,
  DiscoveredEndpoint,
  DiscoveredPage,
  OrganizationSettings,
  Paginated,
  Project,
  ProjectMember,
  ReportFormat,
  ScanJob,
  ScanPolicy,
  ScanProgress,
  ScanReport,
  ScannerHealthSummary,
  ScheduledScan,
  StandardCoverage,
  TargetValidationResult,
  User,
  Vulnerability,
  VulnerabilityDetail,
} from '../types/api';

export const api = axios.create({
  baseURL: '/api/v1',
  headers: { 'Content-Type': 'application/json' },
});

api.interceptors.request.use((config) => {
  const token = useAppStore.getState().accessToken;
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

let refreshingPromise: Promise<string | null> | null = null;

api.interceptors.response.use(
  (res) => res,
  async (error) => {
    const original = error.config;
    if (error.response?.status === 401 && !original._retry) {
      original._retry = true;
      const refresh = useAppStore.getState().refreshToken;
      if (refresh) {
        try {
          if (!refreshingPromise) {
            refreshingPromise = axios
              .post('/api/v1/auth/refresh', { refresh_token: refresh })
              .then((r) => {
                useAppStore.getState().setAuth(r.data.access_token, r.data.refresh_token);
                return r.data.access_token as string;
              })
              .catch(() => {
                useAppStore.getState().clearAuth();
                return null;
              })
              .finally(() => {
                refreshingPromise = null;
              });
          }
          const newAccess = await refreshingPromise;
          if (newAccess) {
            original.headers.Authorization = `Bearer ${newAccess}`;
            return api(original);
          }
        } catch {
          useAppStore.getState().clearAuth();
        }
      } else {
        useAppStore.getState().clearAuth();
      }
    }
    return Promise.reject(error);
  },
);

export const authApi = {
  bootstrapStatus: () => api.get<{ initialized: boolean }>('/auth/bootstrap-status').then((r) => r.data),
  setup: (data: { organization_name: string; full_name: string; email: string; password: string }) =>
    api.post<User>('/auth/setup', data).then((r) => r.data),
  login: (data: { email: string; password: string }) =>
    api.post<{ access_token: string; refresh_token: string; expires_in: number }>('/auth/login', data).then((r) => r.data),
  me: () => api.get<User>('/auth/me').then((r) => r.data),
  logout: (refresh_token: string) => api.post('/auth/logout', { refresh_token }),
};

export const dashboardApi = {
  summary: (projectId?: string) =>
    api.get<DashboardSummary>('/dashboard/summary', { params: projectId ? { project_id: projectId } : {} }).then((r) => r.data),
};

export const projectsApi = {
  list: (params?: { include_archived?: boolean; search?: string; page?: number; page_size?: number }) =>
    api.get<Paginated<Project>>('/projects', { params }).then((r) => r.data),
  get: (id: string) => api.get<Project>(`/projects/${id}`).then((r) => r.data),
  create: (data: {
    name: string;
    description?: string;
    environment: string;
    target_domains: string[];
    authorized_scope_summary?: string;
  }) => api.post<Project>('/projects', data).then((r) => r.data),
  update: (id: string, data: Record<string, unknown>) => api.patch<Project>(`/projects/${id}`, data).then((r) => r.data),
  remove: (id: string) => api.delete(`/projects/${id}`),
  listAuthProfiles: (projectId: string) => api.get<AuthProfile[]>(`/projects/${projectId}/auth-profiles`).then((r) => r.data),
  createAuthProfile: (projectId: string, data: Record<string, unknown>) =>
    api.post<AuthProfile>(`/projects/${projectId}/auth-profiles`, { ...data, project_id: projectId }).then((r) => r.data),
  rotateAuthProfile: (projectId: string, profileId: string, data: Record<string, unknown>) =>
    api.post<AuthProfile>(`/projects/${projectId}/auth-profiles/${profileId}/rotate`, data).then((r) => r.data),
  listMembers: (projectId: string) => api.get<ProjectMember[]>(`/projects/${projectId}/members`).then((r) => r.data),
  upsertMember: (projectId: string, data: { user_id: string; role: string }) =>
    api.post<ProjectMember>(`/projects/${projectId}/members`, data).then((r) => r.data),
  removeMember: (projectId: string, memberId: string) => api.delete(`/projects/${projectId}/members/${memberId}`),
};

export const scansApi = {
  validateTarget: (data: { project_id?: string; target_url: string; environment: string }) =>
    api.post<TargetValidationResult>('/scans/validate-target', data).then((r) => r.data),
  list: (params?: { project_id?: string; page?: number; page_size?: number }) =>
    api.get<Paginated<ScanJob>>('/scans', { params }).then((r) => r.data),
  get: (id: string) => api.get<ScanJob>(`/scans/${id}`).then((r) => r.data),
  create: (data: Record<string, unknown>) => api.post<ScanJob>('/scans', data).then((r) => r.data),
  start: (id: string) => api.post<ScanJob>(`/scans/${id}/start`).then((r) => r.data),
  cancel: (id: string) => api.post<ScanJob>(`/scans/${id}/cancel`).then((r) => r.data),
  progress: (id: string) => api.get<ScanProgress>(`/scans/${id}/progress`).then((r) => r.data),
  pages: (id: string, params?: { crawl_status?: string; page?: number; page_size?: number }) =>
    api.get<Paginated<DiscoveredPage>>(`/scans/${id}/pages`, { params }).then((r) => r.data),
  endpoints: (id: string, params?: { page?: number; page_size?: number }) =>
    api.get<Paginated<DiscoveredEndpoint>>(`/scans/${id}/endpoints`, { params }).then((r) => r.data),
  standards: (id: string, standardName?: string) =>
    api.get<StandardCoverage[]>(`/scans/${id}/standards`, { params: standardName ? { standard_name: standardName } : {} }).then((r) => r.data),
  downloadZapPlan: (id: string) =>
    api.get(`/scans/${id}/zap-plan`, { responseType: 'blob' }).then((r) => r.data as Blob),
  compare: (baselineScanId: string, currentScanId: string) =>
    api
      .get<{
        baseline_scan_id: string;
        current_scan_id: string;
        baseline_risk_score: number;
        current_risk_score: number;
        risk_score_delta: number;
        fixed_findings: Vulnerability[];
        still_open_findings: Vulnerability[];
        reopened_findings: Vulnerability[];
        newly_discovered_findings: Vulnerability[];
      }>('/scans/compare', { params: { baseline_scan_id: baselineScanId, current_scan_id: currentScanId } })
      .then((r) => r.data),
};

export const findingsApi = {
  list: (params?: {
    project_id?: string;
    scan_id?: string;
    severity?: string;
    validation_status?: string;
    source_type?: string;
    search?: string;
    page?: number;
    page_size?: number;
  }) => api.get<Paginated<Vulnerability>>('/findings', { params }).then((r) => r.data),
  get: (id: string) => api.get<VulnerabilityDetail>(`/findings/${id}`).then((r) => r.data),
  update: (id: string, data: Record<string, unknown>) => api.patch<Vulnerability>(`/findings/${id}`, data).then((r) => r.data),
  addComment: (id: string, body: string) => api.post(`/findings/${id}/comments`, { body }).then((r) => r.data),
  retest: (id: string) => api.post(`/findings/${id}/retest`).then((r) => r.data),
  uploadZipSastSca: (projectId: string, file: File) => {
    const fd = new FormData();
    fd.append('project_id', projectId);
    fd.append('archive', file);
    return api.post('/sast-sca/upload-zip', fd, { headers: { 'Content-Type': 'multipart/form-data' } }).then((r) => r.data);
  },
  gitSastSca: (projectId: string, repoUrl: string, branch = 'main') => {
    const fd = new FormData();
    fd.append('project_id', projectId);
    fd.append('repo_url', repoUrl);
    fd.append('branch', branch);
    return api.post('/sast-sca/git-scan', fd, { headers: { 'Content-Type': 'multipart/form-data' } }).then((r) => r.data);
  },
};

export const reportsApi = {
  list: (params?: { project_id?: string; page?: number; page_size?: number }) =>
    api.get<Paginated<ScanReport>>('/reports', { params }).then((r) => r.data),
  generate: (data: { scan_id: string; report_format: ReportFormat; title?: string; classification?: string }) =>
    api.post<ScanReport>('/reports/generate', data).then((r) => r.data),
  downloadBlob: (reportId: string) =>
    api.get(`/reports/${reportId}/download`, { responseType: 'blob' }).then((r) => r.data as Blob),
};

export const integrationsApi = {
  zapHealth: () => api.get<{ available: boolean; version?: string; error?: string; base_url: string }>('/integrations/zap/health').then((r) => r.data),
  list: () => api.get('/integrations').then((r) => r.data),
  create: (data: Record<string, unknown>) => api.post('/integrations', data).then((r) => r.data),
  remove: (id: string) => api.delete(`/integrations/${id}`),
  listUsers: () => api.get<User[]>('/settings/users').then((r) => r.data),
  createUser: (data: Record<string, unknown>) => api.post<User>('/settings/users', data).then((r) => r.data),
  updateUser: (id: string, data: Record<string, unknown>) => api.patch<User>(`/settings/users/${id}`, data).then((r) => r.data),
  auditLogs: () => api.get('/settings/audit-logs').then((r) => r.data),
  updateMyTimezone: (timezone: string) => api.patch<User>('/settings/me/preferences', null, { params: { timezone } }).then((r) => r.data),
  healthDashboard: () => api.get<ScannerHealthSummary>('/integrations/health-dashboard').then((r) => r.data),
  githubActionsTemplate: (projectId: string, apiBaseUrl?: string) =>
    api
      .get<{ filename: string; yaml: string }>('/integrations/github-actions-template', {
        params: { project_id: projectId, api_base_url: apiBaseUrl || window.location.origin },
      })
      .then((r) => r.data),
  getOrgSettings: () => api.get<OrganizationSettings>('/settings/organization').then((r) => r.data),
  updateOrgSettings: (data: Partial<OrganizationSettings>) =>
    api.patch<OrganizationSettings>('/settings/organization', data).then((r) => r.data),
  pruneRetention: () => api.post<{ retention_days: number; scans_pruned: number }>('/settings/retention/prune').then((r) => r.data),
};

export const enterpriseApi = {
  listPolicies: (projectId?: string) =>
    api.get<ScanPolicy[]>('/policies', { params: projectId ? { project_id: projectId } : {} }).then((r) => r.data),
  createPolicy: (data: Record<string, unknown>) => api.post<ScanPolicy>('/policies', data).then((r) => r.data),
  deletePolicy: (id: string) => api.delete(`/policies/${id}`),
  listSchedules: (projectId?: string) =>
    api.get<ScheduledScan[]>('/schedules', { params: projectId ? { project_id: projectId } : {} }).then((r) => r.data),
  createSchedule: (data: Record<string, unknown>) => api.post<ScheduledScan>('/schedules', data).then((r) => r.data),
  updateSchedule: (id: string, data: Record<string, unknown>) => api.patch<ScheduledScan>(`/schedules/${id}`, data).then((r) => r.data),
  deleteSchedule: (id: string) => api.delete(`/schedules/${id}`),
  triggerSchedule: (id: string) => api.post<ScanJob>(`/schedules/${id}/trigger`).then((r) => r.data),
};
