import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, CalendarClock, Play, Plus, Radar, Shield } from 'lucide-react';
import { enterpriseApi, projectsApi, scansApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { EmptyState, LoadingSkeleton, ScanStatusBadge, StatusIndicator } from '../../components/ui/Badges';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';

export function ScanHistoryPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { selectedProjectId, pushToast } = useAppStore();
  const [schedName, setSchedName] = useState('');
  const [schedUrl, setSchedUrl] = useState('');
  const [schedCron, setSchedCron] = useState('0 2 * * 1');
  const [schedProjectId, setSchedProjectId] = useState(selectedProjectId || '');

  const { data, isLoading } = useQuery({
    queryKey: ['scans', selectedProjectId],
    queryFn: () => scansApi.list({ project_id: selectedProjectId || undefined, page_size: 50 }),
    refetchInterval: 8000,
  });

  const { data: schedules } = useQuery({
    queryKey: ['schedules', selectedProjectId],
    queryFn: () => enterpriseApi.listSchedules(selectedProjectId || undefined),
  });

  const { data: policies } = useQuery({
    queryKey: ['policies', selectedProjectId],
    queryFn: () => enterpriseApi.listPolicies(selectedProjectId || undefined),
  });

  const { data: projectsData } = useQuery({
    queryKey: ['projects-sched'],
    queryFn: () => projectsApi.list({ page_size: 100 }),
  });

  const createSchedMut = useMutation({
    mutationFn: () =>
      enterpriseApi.createSchedule({
        project_id: schedProjectId || selectedProjectId,
        name: schedName,
        target_url: schedUrl,
        cron_expression: schedCron,
        scan_profile: 'baseline',
      }),
    onSuccess: () => {
      setSchedName('');
      setSchedUrl('');
      pushToast({ title: 'Scheduled scan created', variant: 'success' });
      qc.invalidateQueries({ queryKey: ['schedules'] });
    },
    onError: (err: any) => pushToast({ title: err?.response?.data?.detail || 'Failed to create schedule', variant: 'error' }),
  });

  const triggerSchedMut = useMutation({
    mutationFn: (id: string) => enterpriseApi.triggerSchedule(id),
    onSuccess: (scan) => {
      pushToast({ title: 'Scheduled assessment triggered', variant: 'success' });
      navigate(`/scans/${scan.id}`);
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Scan History"
        subtitle="Track running, completed, and cancelled automated security assessments across your projects."
        actions={
          <Link to="/scans/new" className="ss-btn-primary no-underline">
            <AppIcon icon={Radar} variant="action" />
            New Security Scan
          </Link>
        }
      />

      {isLoading ? (
        <LoadingSkeleton rows={4} />
      ) : !data?.items.length ? (
        <EmptyState
          icon={<AppIcon icon={Activity} variant="feature" />}
          title="No Security Scans Yet"
          description="Launch an authorized scan using the New Scan Composer to discover pages, API endpoints, and vulnerabilities."
          action={
            <Link to="/scans/new" className="ss-btn-primary no-underline">
              Start a Security Assessment
            </Link>
          }
        />
      ) : (
        <div className="ss-card overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                <th className="py-3 px-4 font-medium">Assessment</th>
                <th className="py-3 px-4 font-medium">Project</th>
                <th className="py-3 px-4 font-medium">Target</th>
                <th className="py-3 px-4 font-medium">Profile</th>
                <th className="py-3 px-4 font-medium">Status</th>
                <th className="py-3 px-4 font-medium">Coverage</th>
                <th className="py-3 px-4 font-medium text-right">Risk Score</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((s) => (
                <tr key={s.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                  <td className="py-3.5 px-4">
                    <Link to={`/scans/${s.id}`} className="font-semibold no-underline hover:underline" style={{ color: 'var(--text-primary)' }}>
                      {s.name}
                    </Link>
                    <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
                      {new Date(s.created_at).toLocaleString()}
                    </div>
                  </td>
                  <td className="py-3.5 px-4 font-medium">{s.project_name || '—'}</td>
                  <td className="py-3.5 px-4 font-mono text-xs" style={{ color: 'var(--text-secondary)' }}>
                    {s.target_url}
                  </td>
                  <td className="py-3.5 px-4 capitalize">{s.scan_profile}</td>
                  <td className="py-3.5 px-4">
                    <ScanStatusBadge status={s.status} />
                  </td>
                  <td className="py-3.5 px-4 font-mono text-xs" style={{ color: 'var(--text-secondary)' }}>
                    {s.pages_crawled}/{s.pages_discovered} pages • {s.endpoints_tested}/{s.endpoints_discovered} APIs
                  </td>
                  <td className="py-3.5 px-4 text-right font-mono font-semibold">{s.risk_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Scheduled Scans & Policies */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <section className="ss-card p-5 lg:col-span-7 space-y-4">
          <h2 className="fl-card-title flex items-center gap-2">
            <AppIcon icon={CalendarClock} variant="inline" style={{ color: 'var(--accent-primary)' }} />
            Scheduled Recurring Scans ({schedules?.length ?? 0})
          </h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              createSchedMut.mutate();
            }}
            className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 items-end"
          >
            <div>
              <label className="fl-label block mb-1">Project</label>
              <select
                value={schedProjectId || selectedProjectId || ''}
                onChange={(e) => setSchedProjectId(e.target.value)}
                required
                className="ss-input"
              >
                <option value="">Select project...</option>
                {projectsData?.items.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="fl-label block mb-1">Schedule Name</label>
              <input required value={schedName} onChange={(e) => setSchedName(e.target.value)} placeholder="Weekly Baseline" className="ss-input" />
            </div>
            <div>
              <label className="fl-label block mb-1">Target URL</label>
              <input required value={schedUrl} onChange={(e) => setSchedUrl(e.target.value)} placeholder="https://staging.example.com" className="ss-input font-mono" />
            </div>
            <div className="flex gap-2">
              <input value={schedCron} onChange={(e) => setSchedCron(e.target.value)} className="ss-input font-mono w-28" aria-label="Cron" />
              <button type="submit" disabled={createSchedMut.isPending} className="ss-btn-secondary shrink-0">
                <AppIcon icon={Plus} variant="inline" />
                Add
              </button>
            </div>
          </form>
          <div className="space-y-2">
            {schedules?.map((s) => (
              <div key={s.id} className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg border text-xs" style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-secondary)' }}>
                <div>
                  <div className="font-semibold">{s.name}</div>
                  <div className="font-mono" style={{ color: 'var(--text-secondary)' }}>{s.target_url} • cron: {s.cron_expression}</div>
                </div>
                <div className="flex items-center gap-2">
                  <StatusIndicator label={s.is_enabled ? 'Enabled' : 'Paused'} tone={s.is_enabled ? 'success' : 'neutral'} />
                  <button onClick={() => triggerSchedMut.mutate(s.id)} className="ss-btn-secondary py-1 px-2.5 text-xs">
                    <AppIcon icon={Play} variant="inline" />
                    Run Now
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="ss-card p-5 lg:col-span-5 space-y-3">
          <h2 className="fl-card-title flex items-center gap-2">
            <AppIcon icon={Shield} variant="inline" style={{ color: 'var(--accent-primary)' }} />
            Reusable Scan Policies ({policies?.length ?? 0})
          </h2>
          {!policies?.length ? (
            <div className="text-xs" style={{ color: 'var(--text-secondary)' }}>
              No custom scan policies defined yet. Create policies via API or attach default safety limits per project.
            </div>
          ) : (
            <div className="space-y-2">
              {policies.map((p) => (
                <div key={p.id} className="p-3 rounded-lg border text-xs" style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-secondary)' }}>
                  <div className="font-semibold">{p.name}</div>
                  <div className="font-mono mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                    {p.scan_profile} • max {p.max_pages} pages @ {p.max_requests_per_second} req/s
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
