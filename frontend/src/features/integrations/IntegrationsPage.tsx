import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Code2, Copy, GitBranch, Plug, RefreshCw, Upload } from 'lucide-react';
import { findingsApi, integrationsApi, projectsApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { StatusIndicator } from '../../components/ui/Badges';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';

export function IntegrationsPage() {
  const { selectedProjectId, pushToast } = useAppStore();
  const [projectId, setProjectId] = useState(selectedProjectId || '');
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [repoUrl, setRepoUrl] = useState('');
  const [branch, setBranch] = useState('main');
  const [scanResult, setScanResult] = useState<any>(null);
  const [scanError, setScanError] = useState('');
  const [ghYaml, setGhYaml] = useState('');

  const { data: zapHealth } = useQuery({
    queryKey: ['zap-health'],
    queryFn: () => integrationsApi.zapHealth(),
  });

  const { data: healthDash, refetch: refetchHealth } = useQuery({
    queryKey: ['scanner-health-dashboard'],
    queryFn: () => integrationsApi.healthDashboard(),
  });

  const { data: projects } = useQuery({
    queryKey: ['projects-int'],
    queryFn: () => projectsApi.list({ page_size: 100 }),
  });

  const ghMut = useMutation({
    mutationFn: () => integrationsApi.githubActionsTemplate(projectId),
    onSuccess: (res) => {
      setGhYaml(res.yaml);
      pushToast({ title: 'GitHub Actions workflow generated', variant: 'success' });
    },
  });

  const zipMut = useMutation({
    mutationFn: () => findingsApi.uploadZipSastSca(projectId, zipFile!),
    onSuccess: (res) => {
      setScanError('');
      setScanResult(res);
      pushToast({ title: 'SAST & SCA analysis finished', variant: 'success' });
    },
    onError: (err: any) => setScanError(err?.response?.data?.detail || 'ZIP source analysis failed'),
  });

  const gitMut = useMutation({
    mutationFn: () => findingsApi.gitSastSca(projectId, repoUrl, branch),
    onSuccess: (res) => {
      setScanError('');
      setScanResult(res);
      pushToast({ title: 'Git SAST & SCA analysis finished', variant: 'success' });
    },
    onError: (err: any) => setScanError(err?.response?.data?.detail || 'Git source analysis failed'),
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Integrations & Source Code Analysis"
        subtitle="Monitor OWASP ZAP scanner connectivity and run isolated SAST / SCA source and dependency assessments."
      />

      {/* Multi-Scanner & Background Worker Health Dashboard */}
      <section className="ss-card fl-frost-surface p-5 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="fl-card-title flex items-center gap-2">
            <AppIcon icon={Plug} variant="inline" style={{ color: 'var(--accent-primary)' }} />
            Multi-Scanner & Worker Health Dashboard
          </h2>
          <div className="flex items-center gap-2">
            <StatusIndicator
              label={zapHealth?.available ? `OWASP ZAP v${zapHealth.version}` : 'ZAP Daemon Offline'}
              tone={zapHealth?.available ? 'success' : 'warning'}
            />
            <button onClick={() => refetchHealth()} className="ss-btn-secondary py-1.5 px-2.5 text-xs">
              <AppIcon icon={RefreshCw} variant="inline" />
              Refresh
            </button>
          </div>
        </div>
        {healthDash && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
            {[
              { label: 'OWASP ZAP', ok: healthDash.owasp_zap.available, meta: healthDash.owasp_zap.version || 'Offline' },
              { label: 'Semgrep SAST', ok: healthDash.semgrep.available, meta: healthDash.semgrep.version || 'Missing' },
              { label: 'pip-audit', ok: healthDash.pip_audit.available, meta: healthDash.pip_audit.version || 'Missing' },
              { label: 'npm audit', ok: healthDash.npm_audit.available, meta: healthDash.npm_audit.version || 'Missing' },
              { label: 'Redis Broker', ok: healthDash.redis.available, meta: healthDash.redis.available ? 'Connected' : 'Down' },
              { label: 'Celery Workers', ok: healthDash.celery_workers.available, meta: `${healthDash.celery_workers.workers.length} online` },
            ].map((item) => (
              <div key={item.label} className="p-3 rounded-lg border space-y-1.5" style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-surface)' }}>
                <div className="text-[11.5px] font-medium" style={{ color: 'var(--text-secondary)' }}>{item.label}</div>
                <StatusIndicator label={item.meta} tone={item.ok ? 'success' : 'warning'} />
              </div>
            ))}
          </div>
        )}
        <div className="text-xs font-mono" style={{ color: 'var(--text-secondary)' }}>
          ZAP Endpoint: {zapHealth?.base_url || 'Configured via ZAP_BASE_URL'}
        </div>
      </section>

      {/* SAST / SCA Source Analysis */}
      <section className="ss-card p-6 space-y-4">
        <div>
          <h2 className="fl-card-title flex items-center gap-2">
            <AppIcon icon={Code2} variant="inline" style={{ color: 'var(--accent-primary)' }} />
            Optional Source Code (SAST) & Dependency (SCA) Assessment
          </h2>
          <p className="text-[13px] mt-1 mb-0" style={{ color: 'var(--text-secondary)' }}>
            Archives and cloned repositories are analyzed in isolated temporary directories without executing untrusted project code.
          </p>
        </div>

        <div>
          <label className="fl-label block mb-1.5">Target Project</label>
          <select value={projectId} onChange={(e) => setProjectId(e.target.value)} className="ss-input max-w-md">
            <option value="">Select a project...</option>
            {projects?.items.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (projectId && zipFile) zipMut.mutate();
            }}
            className="p-4 rounded-xl border space-y-3"
            style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-secondary)' }}
          >
            <div className="text-[13px] font-semibold flex items-center gap-2">
              <AppIcon icon={Upload} variant="inline" />
              ZIP Source Archive Upload
            </div>
            <input
              type="file"
              accept=".zip"
              onChange={(e) => setZipFile(e.target.files?.[0] || null)}
              className="text-xs block w-full"
            />
            <button type="submit" disabled={!projectId || !zipFile || zipMut.isPending} className="ss-btn-primary">
              {zipMut.isPending ? 'Analyzing Archive...' : 'Run SAST + SCA on Archive'}
            </button>
          </form>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (projectId && repoUrl) gitMut.mutate();
            }}
            className="p-4 rounded-xl border space-y-3"
            style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-secondary)' }}
          >
            <div className="text-[13px] font-semibold flex items-center gap-2">
              <AppIcon icon={GitBranch} variant="inline" />
              Authorized Git Repository Scan
            </div>
            <input
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/org/repo.git"
              className="ss-input font-mono"
            />
            <input value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="main" className="ss-input font-mono" />
            <button type="submit" disabled={!projectId || !repoUrl || gitMut.isPending} className="ss-btn-secondary">
              {gitMut.isPending ? 'Cloning & Scanning...' : 'Run SAST + SCA on Git Repo'}
            </button>
          </form>
        </div>

        {scanError && (
          <div className="p-3 rounded-lg text-xs border" style={{ color: 'var(--sev-critical)', borderColor: 'var(--sev-critical-border)', backgroundColor: 'var(--sev-critical-bg)' }}>
            {scanError}
          </div>
        )}

        {scanResult && (
          <div className="p-4 rounded-lg border text-[13px] space-y-1.5" style={{ borderColor: 'var(--status-success-border)', backgroundColor: 'var(--status-success-bg)' }}>
            <div className="font-semibold">
              Analysis Complete: {scanResult.findings_count} total finding(s) ({scanResult.sast_findings} SAST, {scanResult.sca_findings} SCA)
            </div>
            <div className="text-xs">Engines: {scanResult.sast_engine} + {scanResult.sca_engine}</div>
            {scanResult.limitations?.length > 0 && (
              <div className="pt-1 text-xs" style={{ color: 'var(--text-secondary)' }}>
                Limitations: {scanResult.limitations.map((l: any) => `${l.scanner}: ${l.reason}`).join(' | ')}
              </div>
            )}
          </div>
        )}
      </section>

      {/* GitHub Actions CI/CD Integration Generator */}
      <section className="ss-card p-6 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="fl-card-title">GitHub Actions CI/CD Integration</h2>
            <p className="text-[12.5px] m-0 mt-0.5" style={{ color: 'var(--text-secondary)' }}>
              Generate a ready-to-commit workflow file for automated PR SAST & SCA checks against the selected project.
            </p>
          </div>
          <button onClick={() => ghMut.mutate()} disabled={!projectId || ghMut.isPending} className="ss-btn-secondary">
            <AppIcon icon={GitBranch} variant="action" />
            Generate Workflow YAML
          </button>
        </div>
        {ghYaml && (
          <div className="space-y-2">
            <div className="flex justify-end">
              <button
                onClick={() => {
                  navigator.clipboard?.writeText(ghYaml);
                  pushToast({ title: 'Workflow YAML copied to clipboard', variant: 'success' });
                }}
                className="ss-btn-secondary py-1 px-2.5 text-xs"
              >
                <AppIcon icon={Copy} variant="inline" />
                Copy YAML
              </button>
            </div>
            <pre className="p-3.5 rounded-lg text-xs overflow-x-auto border m-0" style={{ backgroundColor: 'var(--bg-secondary)', borderColor: 'var(--border-color)' }}>
              {ghYaml}
            </pre>
          </div>
        )}
      </section>
    </div>
  );
}
