import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Ban, CheckCircle2, Clock, Download, FileText, Globe, ShieldCheck, Terminal } from 'lucide-react';
import { findingsApi, reportsApi, scansApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { LoadingSkeleton, ScanStatusBadge, SeverityBadge, StatusIndicator, ValidationStatusBadge } from '../../components/ui/Badges';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';

export function ScanDetailPage() {
  const { scanId = '' } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { accessToken: token, pushToast } = useAppStore();
  const [tab, setTab] = useState<'overview' | 'findings' | 'pages' | 'endpoints' | 'standards' | 'logs'>('overview');

  const { data: scan } = useQuery({
    queryKey: ['scan', scanId],
    queryFn: () => scansApi.get(scanId),
    enabled: Boolean(scanId),
    refetchInterval: 4000,
  });

  const { data: progress, refetch: refetchProgress } = useQuery({
    queryKey: ['scan-progress', scanId],
    queryFn: () => scansApi.progress(scanId),
    enabled: Boolean(scanId),
    refetchInterval: 3000,
  });

  const { data: pagesData } = useQuery({
    queryKey: ['scan-pages', scanId],
    queryFn: () => scansApi.pages(scanId, { page_size: 100 }),
    enabled: Boolean(scanId) && tab === 'pages',
  });

  const { data: endpointsData } = useQuery({
    queryKey: ['scan-endpoints', scanId],
    queryFn: () => scansApi.endpoints(scanId, { page_size: 100 }),
    enabled: Boolean(scanId) && tab === 'endpoints',
  });

  const { data: findingsData } = useQuery({
    queryKey: ['scan-findings', scanId],
    queryFn: () => findingsApi.list({ scan_id: scanId, page_size: 100 }),
    enabled: Boolean(scanId) && (tab === 'findings' || tab === 'overview'),
  });

  const { data: standardsData } = useQuery({
    queryKey: ['scan-standards', scanId],
    queryFn: () => scansApi.standards(scanId),
    enabled: Boolean(scanId) && tab === 'standards',
  });

  const handleDownloadZapPlan = async () => {
    try {
      const blob = await scansApi.downloadZapPlan(scanId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `zap-plan-${scanId.slice(0, 8)}.yaml`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      pushToast({ title: 'Unable to export ZAP Automation Plan', variant: 'error' });
    }
  };

  useEffect(() => {
    if (!scanId || !token) return;
    if (scan && ['completed', 'failed', 'cancelled'].includes(scan.status)) return;

    const es = new EventSource(`/api/v1/scans/${scanId}/events?token=${encodeURIComponent(token)}`);
    const handleMsg = () => {
      refetchProgress();
      qc.invalidateQueries({ queryKey: ['scan', scanId] });
    };
    es.addEventListener('progress', handleMsg);
    es.addEventListener('log', handleMsg);
    es.addEventListener('completed', handleMsg);
    es.addEventListener('failed', handleMsg);
    es.addEventListener('cancelled', handleMsg);
    return () => es.close();
  }, [scanId, token, scan?.status]);

  const cancelMut = useMutation({
    mutationFn: () => scansApi.cancel(scanId),
    onSuccess: () => {
      pushToast({ title: 'Cancellation requested', variant: 'warning' });
      qc.invalidateQueries({ queryKey: ['scan', scanId] });
      qc.invalidateQueries({ queryKey: ['scan-progress', scanId] });
    },
  });

  const reportMut = useMutation({
    mutationFn: () => reportsApi.generate({ scan_id: scanId, report_format: 'pdf' }),
    onSuccess: () => {
      pushToast({ title: 'PDF report generated', variant: 'success' });
      navigate('/reports');
    },
  });

  if (!scan || !progress) {
    return <LoadingSkeleton rows={5} />;
  }

  const isRunning = !['completed', 'failed', 'cancelled'].includes(scan.status);

  return (
    <div className="space-y-6">
      <PageHeader
        title={scan.name}
        subtitle={`${scan.target_url} • Profile: ${scan.scan_profile.toUpperCase()} • Elapsed: ${progress.elapsed_seconds}s`}
        actions={
          <>
            <ScanStatusBadge status={scan.status} />
            {isRunning && (
              <button
                onClick={() => cancelMut.mutate()}
                disabled={cancelMut.isPending}
                className="ss-btn-secondary"
                style={{ color: 'var(--sev-critical)', borderColor: 'var(--sev-critical-border)' }}
              >
                <AppIcon icon={Ban} variant="action" />
                Cancel Scan
              </button>
            )}
            <button onClick={handleDownloadZapPlan} className="ss-btn-secondary">
              <AppIcon icon={Download} variant="action" />
              ZAP Plan YAML
            </button>
            <button onClick={() => reportMut.mutate()} disabled={reportMut.isPending} className="ss-btn-primary">
              <AppIcon icon={FileText} variant="action" />
              {reportMut.isPending ? 'Generating PDF...' : 'Generate PDF Report'}
            </button>
          </>
        }
      />

      {/* Live Scan Operations Console Card */}
      <div className="ss-card fl-frost-surface p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="text-[12px] uppercase tracking-wider font-mono" style={{ color: 'var(--text-muted)' }}>
              Active Execution Stage
            </div>
            <div className="text-[17px] font-semibold capitalize flex items-center gap-2">
              <span>{progress.current_stage.replace(/_/g, ' ')}</span>
              {progress.current_scanner && (
                <span className="text-[12.5px] font-normal font-mono" style={{ color: 'var(--text-secondary)' }}>
                  — {progress.current_scanner}
                </span>
              )}
            </div>
          </div>
          <div className="text-right">
            <div className="text-[28px] font-semibold font-mono leading-none" style={{ color: 'var(--accent-primary)' }}>
              {progress.progress_percent}%
            </div>
            <div className="text-[11.5px] mt-1 flex items-center justify-end gap-1" style={{ color: 'var(--text-secondary)' }}>
              <AppIcon icon={Clock} variant="inline" />
              <span className="font-mono">{progress.elapsed_seconds}s</span>
            </div>
          </div>
        </div>

        <div className="w-full h-2.5 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--bg-secondary)' }}>
          <div
            className="h-full rounded-full transition-all duration-300"
            style={{ width: `${progress.progress_percent}%`, backgroundColor: 'var(--accent-primary)' }}
          />
        </div>

        {progress.current_url && (
          <div className="flex items-center gap-2 text-[12px] font-mono truncate px-3 py-2 rounded-lg border" style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-color)', color: 'var(--text-secondary)' }}>
            <AppIcon icon={Globe} variant="inline" style={{ color: 'var(--accent-primary)' }} />
            <span className="truncate">{progress.current_url}</span>
          </div>
        )}

        {/* Honest Coverage Telemetry Grid */}
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2.5">
          {[
            { label: 'Discovered Pages', val: progress.pages_discovered },
            { label: 'Queued / Visited', val: `${progress.pages_queued ?? 0} / ${progress.pages_visited ?? progress.pages_crawled}` },
            { label: 'Crawled Pages', val: progress.pages_crawled },
            { label: 'Tested Pages', val: progress.pages_tested },
            { label: 'Failed / Skipped', val: `${progress.pages_failed} / ${progress.pages_skipped}` },
            { label: 'Discovered APIs', val: progress.endpoints_discovered },
            { label: 'Tested APIs', val: progress.endpoints_tested },
            { label: 'Risk Score', val: `${scan.risk_score}/100` },
          ].map((m) => (
            <div key={m.label} className="p-3 rounded-lg border" style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-surface)' }}>
              <div className="text-[10.5px] uppercase tracking-wide" style={{ color: 'var(--text-muted)' }}>
                {m.label}
              </div>
              <div className="text-[16px] font-semibold font-mono mt-1">{m.val}</div>
            </div>
          ))}
        </div>
      </div>

      {scan.error_message && (
        <div
          className="p-4 rounded-lg border text-[13px]"
          style={{ backgroundColor: 'var(--sev-critical-bg)', borderColor: 'var(--sev-critical-border)', color: 'var(--sev-critical)' }}
        >
          <strong>Scan Error:</strong> {scan.error_message}
        </div>
      )}

      {progress.limitations.length > 0 && (
        <div className="ss-card p-4 border" style={{ borderColor: 'var(--sev-medium-border)' }}>
          <div className="text-[13px] font-semibold flex items-center gap-2 mb-2" style={{ color: 'var(--sev-medium)' }}>
            <AppIcon icon={AlertTriangle} variant="inline" />
            Recorded Coverage & Scanner Limitations
          </div>
          <ul className="m-0 pl-5 space-y-1 text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
            {progress.limitations.map((l, idx) => (
              <li key={idx}>
                <strong>{l.scanner}:</strong> {l.reason} ({l.impact})
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b pb-2.5" style={{ borderColor: 'var(--border-color)' }}>
        {[
          { id: 'overview', label: 'Stage Timeline & Engines' },
          { id: 'findings', label: `Vulnerabilities (${findingsData?.total ?? 0})` },
          { id: 'pages', label: `Discovered Pages (${progress.pages_discovered})` },
          { id: 'endpoints', label: `API Endpoints (${progress.endpoints_discovered})` },
          { id: 'standards', label: 'Standards Coverage' },
          { id: 'logs', label: `Activity Console (${progress.recent_logs.length})` },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id as typeof tab)}
            className="px-3.5 py-1.5 rounded-lg text-[13px] font-medium cursor-pointer border-0 transition-colors"
            style={{
              backgroundColor: tab === t.id ? 'var(--accent-soft)' : 'transparent',
              color: tab === t.id ? 'var(--accent-primary)' : 'var(--text-secondary)',
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Stage Pipeline Timeline */}
          <div className="ss-card p-5 lg:col-span-6">
            <h2 className="fl-card-title mb-4">Scan Stage Pipeline</h2>
            <div className="space-y-2.5">
              {progress.stages.map((st) => {
                const tone =
                  st.status === 'completed'
                    ? 'success'
                    : st.status === 'running'
                      ? 'accent'
                      : st.status === 'failed'
                        ? 'danger'
                        : st.status === 'skipped' || st.status === 'cancelled'
                          ? 'warning'
                          : 'neutral';
                return (
                  <div
                    key={st.id}
                    className="flex items-center justify-between p-3 rounded-lg border"
                    style={{ borderColor: 'var(--border-color)', backgroundColor: st.status === 'running' ? 'var(--accent-soft)' : 'var(--bg-surface)' }}
                  >
                    <div className="flex items-center gap-2.5">
                      <AppIcon
                        icon={st.status === 'completed' ? CheckCircle2 : Clock}
                        variant="inline"
                        style={{ color: st.status === 'completed' ? 'var(--status-success)' : 'var(--text-muted)' }}
                      />
                      <span className="capitalize text-[13px] font-medium">{st.stage_name.replace(/_/g, ' ')}</span>
                    </div>
                    <StatusIndicator label={st.status} tone={tone} pulse={st.status === 'running'} />
                  </div>
                );
              })}
            </div>
          </div>

          {/* Scanner Versions & Auth + Live Feed Preview */}
          <div className="lg:col-span-6 space-y-5">
            <div className="ss-card p-5 space-y-3">
              <h2 className="fl-card-title">Engine & Authentication Telemetry</h2>
              <div className="text-[13px] flex items-center justify-between p-3 rounded-lg" style={{ backgroundColor: 'var(--bg-secondary)' }}>
                <span style={{ color: 'var(--text-secondary)' }}>Authentication Verification</span>
                <StatusIndicator
                  label={
                    scan.auth_verified === true
                      ? 'Verified Session'
                      : scan.auth_verified === false
                        ? 'Unverified'
                        : 'Unauthenticated'
                  }
                  tone={scan.auth_verified === true ? 'success' : scan.auth_verified === false ? 'danger' : 'neutral'}
                />
              </div>
              <div>
                <div className="fl-label mb-1.5">Recorded Tool Versions</div>
                <pre className="p-3 rounded-lg text-[12px] overflow-x-auto m-0" style={{ backgroundColor: 'var(--bg-secondary)' }}>
                  {JSON.stringify(scan.tool_versions, null, 2)}
                </pre>
              </div>
            </div>

            <div className="ss-card p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="fl-card-title flex items-center gap-2">
                  <AppIcon icon={Terminal} variant="inline" style={{ color: 'var(--accent-primary)' }} />
                  Recent Activity Stream
                </h2>
                <button
                  onClick={() => setTab('logs')}
                  className="text-[12px] font-medium border-0 bg-transparent cursor-pointer"
                  style={{ color: 'var(--accent-primary)' }}
                >
                  Full console
                </button>
              </div>
              <div className="font-mono text-[11.5px] space-y-1.5 max-h-56 overflow-y-auto p-3 rounded-lg" style={{ backgroundColor: 'var(--bg-secondary)' }}>
                {progress.recent_logs.slice(-8).map((l) => (
                  <div key={l.id} className="leading-relaxed">
                    <span style={{ color: 'var(--text-muted)' }}>[{new Date(l.created_at).toLocaleTimeString()}]</span>{' '}
                    <span className="font-semibold">[{l.level}]</span> {l.message}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === 'findings' && (
        <div className="ss-card overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                <th className="py-3 px-4 font-medium">ID</th>
                <th className="py-3 px-4 font-medium">Vulnerability</th>
                <th className="py-3 px-4 font-medium">Severity</th>
                <th className="py-3 px-4 font-medium">Status</th>
                <th className="py-3 px-4 font-medium">URL</th>
              </tr>
            </thead>
            <tbody>
              {findingsData?.items.map((f) => (
                <tr key={f.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                  <td className="py-3 px-4 font-mono text-xs">{f.finding_key}</td>
                  <td className="py-3 px-4 font-semibold">
                    <Link to={`/vulnerabilities/${f.id}`} className="no-underline hover:underline" style={{ color: 'var(--text-primary)' }}>
                      {f.title}
                    </Link>
                  </td>
                  <td className="py-3 px-4">
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="py-3 px-4">
                    <ValidationStatusBadge status={f.validation_status} />
                  </td>
                  <td className="py-3 px-4 font-mono text-xs" style={{ color: 'var(--text-secondary)' }}>
                    {f.affected_url}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'pages' && (
        <div className="ss-card overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                <th className="py-3 px-4 font-medium">URL</th>
                <th className="py-3 px-4 font-medium">Status</th>
                <th className="py-3 px-4 font-medium">Crawl State</th>
                <th className="py-3 px-4 font-medium">Tested</th>
                <th className="py-3 px-4 font-medium">Forms / Inputs</th>
              </tr>
            </thead>
            <tbody>
              {pagesData?.items.map((p) => (
                <tr key={p.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                  <td className="py-2.5 px-4 font-mono text-xs">{p.normalized_url}</td>
                  <td className="py-2.5 px-4 font-mono text-xs">{p.status_code ?? '—'}</td>
                  <td className="py-2.5 px-4 capitalize text-xs">{p.crawl_status}</td>
                  <td className="py-2.5 px-4 text-xs">{p.tested ? 'Yes' : 'No'}</td>
                  <td className="py-2.5 px-4 font-mono text-xs">
                    {p.forms_count} / {p.inputs_count}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'endpoints' && (
        <div className="ss-card overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                <th className="py-3 px-4 font-medium">Method</th>
                <th className="py-3 px-4 font-medium">Path</th>
                <th className="py-3 px-4 font-medium">Source</th>
                <th className="py-3 px-4 font-medium">Auth Req.</th>
                <th className="py-3 px-4 font-medium">Tested</th>
              </tr>
            </thead>
            <tbody>
              {endpointsData?.items.map((ep) => (
                <tr key={ep.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                  <td className="py-2.5 px-4 font-mono font-semibold text-xs">{ep.http_method}</td>
                  <td className="py-2.5 px-4 font-mono text-xs">{ep.path}</td>
                  <td className="py-2.5 px-4 text-xs">{ep.source}</td>
                  <td className="py-2.5 px-4 text-xs">{ep.auth_required === null ? 'Unknown' : ep.auth_required ? 'Yes' : 'No'}</td>
                  <td className="py-2.5 px-4 text-xs">{ep.tested ? 'Yes' : 'No'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'standards' && (
        <div className="space-y-3">
          <div className="ss-card p-4 text-[12.5px] flex items-center gap-2" style={{ color: 'var(--text-secondary)' }}>
            <AppIcon icon={ShieldCheck} variant="inline" style={{ color: 'var(--accent-primary)' }} />
            <span>
              Automated mappings across OWASP ASVS 5.0, OWASP WSTG v4.2, and OWASP API Security Top 10 (2023). Automated execution does not imply formal compliance certification.
            </span>
          </div>
          <div className="ss-card overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                  <th className="py-3 px-4 font-medium">Standard</th>
                  <th className="py-3 px-4 font-medium">Requirement ID</th>
                  <th className="py-3 px-4 font-medium">Description</th>
                  <th className="py-3 px-4 font-medium">Status</th>
                  <th className="py-3 px-4 font-medium">Evidence / Result</th>
                </tr>
              </thead>
              <tbody>
                {!standardsData?.length ? (
                  <tr>
                    <td colSpan={5} className="py-6 px-4 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                      No standards coverage records recorded for this scan yet.
                    </td>
                  </tr>
                ) : (
                  standardsData.map((row) => {
                    const tone =
                      row.execution_status === 'passed'
                        ? 'success'
                        : row.execution_status === 'failed'
                          ? 'danger'
                          : row.execution_status === 'needs_manual_review'
                            ? 'warning'
                            : 'neutral';
                    return (
                      <tr key={row.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                        <td className="py-2.5 px-4 text-xs font-medium">
                          {row.standard_name} <span style={{ color: 'var(--text-muted)' }}>({row.standard_version})</span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-xs font-semibold">{row.requirement_id}</td>
                        <td className="py-2.5 px-4 text-xs">{row.description}</td>
                        <td className="py-2.5 px-4">
                          <StatusIndicator label={row.execution_status.replace(/_/g, ' ')} tone={tone} />
                        </td>
                        <td className="py-2.5 px-4 text-xs" style={{ color: 'var(--text-secondary)' }}>
                          {row.evidence || row.result || '—'}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'logs' && (
        <div className="ss-card p-4 font-mono text-[12px] space-y-1.5 max-h-[460px] overflow-y-auto" style={{ backgroundColor: 'var(--bg-secondary)' }}>
          {progress.recent_logs.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }}>No logs recorded yet.</div>
          ) : (
            progress.recent_logs.map((l) => (
              <div key={l.id}>
                <span style={{ color: 'var(--text-muted)' }}>[{new Date(l.created_at).toLocaleTimeString()}]</span>{' '}
                <span className="font-semibold">[{l.level}]</span> [{l.stage}] {l.message}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
