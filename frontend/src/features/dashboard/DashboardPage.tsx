import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  ArrowUpRight,
  CheckCircle2,
  FolderKanban,
  Globe,
  Radar,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { dashboardApi, findingsApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { EmptyState, LoadingSkeleton, ScanStatusBadge, SeverityBadge, ValidationStatusBadge } from '../../components/ui/Badges';
import { ChartCard, MetricCard, PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';

const SEV_CHART_COLORS: Record<string, string> = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
  informational: 'var(--sev-info)',
};

function FrostlineTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null;
  return (
    <div
      className="ss-card px-3 py-2 text-xs shadow-lg"
      style={{ backgroundColor: 'var(--bg-elevated)', borderColor: 'var(--border-frost)' }}
    >
      {label && <div className="font-semibold mb-1">{label}</div>}
      <div className="space-y-0.5">
        {payload.map((entry: any, i: number) => (
          <div key={i} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5" style={{ color: 'var(--text-secondary)' }}>
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color || 'var(--accent-primary)' }} />
              {entry.name || entry.dataKey}
            </span>
            <span className="font-mono font-semibold" style={{ color: 'var(--text-primary)' }}>
              {entry.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function DashboardPage() {
  const selectedProjectId = useAppStore((s) => s.selectedProjectId);

  const { data, isLoading } = useQuery({
    queryKey: ['dashboard-summary', selectedProjectId],
    queryFn: () => dashboardApi.summary(selectedProjectId || undefined),
    refetchInterval: 10000,
  });

  const { data: recentFindings } = useQuery({
    queryKey: ['dashboard-recent-findings', selectedProjectId],
    queryFn: () => findingsApi.list({ project_id: selectedProjectId || undefined, page_size: 5 }),
    refetchInterval: 15000,
  });

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Overview"
          subtitle="Your application's security posture, assessment activity and vulnerability intelligence."
        />
        <LoadingSkeleton rows={4} />
      </div>
    );
  }

  if (!data) return null;

  const isFirstUse = data.total_projects === 0 && data.total_completed_scans === 0;
  const totalSeverityCount =
    (data.severity_counts.critical ?? 0) +
    (data.severity_counts.high ?? 0) +
    (data.severity_counts.medium ?? 0) +
    (data.severity_counts.low ?? 0) +
    (data.severity_counts.informational ?? 0);

  // Honest trend gating: require >= 2 historical points AND >= 2 completed scans so we never draw single-point fake trends
  const hasEnoughTrendHistory = data.vulnerability_trends.length >= 2 && data.total_completed_scans >= 2;

  return (
    <div className="space-y-7">
      {/* A. Page Introduction */}
      <PageHeader
        title="Security Overview"
        subtitle="Your application's security posture, assessment activity and vulnerability intelligence."
        actions={
          <>
            <Link to="/projects" className="ss-btn-secondary no-underline">
              <AppIcon icon={FolderKanban} variant="action" />
              Manage Projects
            </Link>
            <Link to="/scans/new" className="ss-btn-primary no-underline">
              <AppIcon icon={Radar} variant="action" />
              New Security Scan
            </Link>
          </>
        }
      />

      {isFirstUse ? (
        <EmptyState
          icon={<AppIcon icon={ShieldCheck} variant="feature" />}
          title="Ready for Your First Security Assessment"
          description="Create an application project and run an authorized scan to populate live attack-surface discovery, vulnerability intelligence, and audit reports."
          action={
            <div className="flex items-center gap-2.5 flex-wrap justify-center">
              <Link to="/projects" className="ss-btn-secondary no-underline">
                Create Project
              </Link>
              <Link to="/scans/new" className="ss-btn-primary no-underline">
                Start a Security Assessment
              </Link>
            </div>
          }
        />
      ) : (
        <>
          {/* B. Primary Security Metrics (Asymmetric Executive Hierarchy) */}
          <section aria-label="Primary Security Metrics" className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Hero Posture Card */}
            <div className="ss-card fl-frost-surface p-5 lg:col-span-4 flex flex-col justify-between">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="text-[12.5px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                    Average Risk Score
                  </div>
                  <div className="mt-2 flex items-baseline gap-2">
                    <span className="text-[36px] font-semibold font-mono tracking-tight leading-none">
                      {data.average_risk_score}
                    </span>
                    <span className="text-xs font-mono" style={{ color: 'var(--text-muted)' }}>
                      / 100
                    </span>
                  </div>
                </div>
                <span
                  className="w-9 h-9 rounded-lg flex items-center justify-center border"
                  style={{
                    backgroundColor: 'var(--bg-surface)',
                    borderColor: 'var(--border-frost)',
                    color: 'var(--accent-primary)',
                  }}
                >
                  <AppIcon icon={ShieldAlert} variant="feature" />
                </span>
              </div>

              <div className="grid grid-cols-2 gap-2.5 mt-5 pt-4 border-t" style={{ borderColor: 'var(--border-color)' }}>
                <div>
                  <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>Confirmed / Potential</div>
                  <div className="text-[13.5px] font-mono font-semibold mt-0.5">
                    {data.confirmed_findings} <span style={{ color: 'var(--text-muted)' }}>/</span> {data.potential_findings}
                  </div>
                </div>
                <div>
                  <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>Open / Fixed</div>
                  <div className="text-[13.5px] font-mono font-semibold mt-0.5">
                    {data.open_vulnerabilities}{' '}
                    <span style={{ color: 'var(--text-muted)' }}>/</span>{' '}
                    <span style={{ color: 'var(--status-success)' }}>{data.fixed_vulnerabilities}</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Operational & Surface Metrics */}
            <div className="lg:col-span-8 grid grid-cols-2 sm:grid-cols-3 gap-4">
              <MetricCard
                label="Projects"
                value={data.total_projects}
                icon={FolderKanban}
                meta="Active workspaces"
              />
              <MetricCard
                label="Completed Scans"
                value={data.total_completed_scans}
                icon={CheckCircle2}
                meta={`${data.running_scans} running now`}
                toneColor="var(--status-success)"
              />
              <MetricCard
                label="Running Scans"
                value={data.running_scans}
                icon={Activity}
                meta={data.running_scans > 0 ? 'Live telemetry active' : 'Workers idle'}
                accent={data.running_scans > 0}
              />
              <MetricCard
                label="Discovered URLs"
                value={data.total_discovered_urls}
                icon={Globe}
                meta="Normalized routes"
              />
              <MetricCard
                label="API Endpoints"
                value={data.total_discovered_endpoints}
                icon={Radar}
                meta="XHR & OpenAPI"
              />
              <MetricCard
                label="Open Vulnerabilities"
                value={data.open_vulnerabilities}
                icon={ShieldAlert}
                meta={`${data.fixed_vulnerabilities} remediated`}
                toneColor={data.open_vulnerabilities > 0 ? 'var(--sev-high)' : 'var(--status-success)'}
              />
            </div>
          </section>

          {/* C. Vulnerability Distribution Strip */}
          <section className="ss-card p-5" aria-label="Vulnerability Distribution">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3.5">
              <div>
                <h2 className="fl-card-title">Vulnerability Distribution</h2>
                <p className="text-[12.5px] m-0 mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                  Severity breakdown across {totalSeverityCount} tracked finding(s)
                </p>
              </div>
              <Link to="/vulnerabilities" className="text-[12.5px] font-medium no-underline inline-flex items-center gap-1" style={{ color: 'var(--accent-primary)' }}>
                Inspect all findings
                <AppIcon icon={ArrowUpRight} variant="inline" />
              </Link>
            </div>

            {/* Proportional Severity Bar */}
            <div
              className="w-full h-2.5 rounded-full overflow-hidden flex mb-4"
              style={{ backgroundColor: 'var(--bg-secondary)' }}
            >
              {(['critical', 'high', 'medium', 'low', 'informational'] as const).map((sev) => {
                const cnt = data.severity_counts[sev] ?? 0;
                if (!cnt || !totalSeverityCount) return null;
                return (
                  <div
                    key={sev}
                    style={{
                      width: `${(cnt / totalSeverityCount) * 100}%`,
                      backgroundColor: SEV_CHART_COLORS[sev],
                    }}
                    title={`${sev}: ${cnt}`}
                  />
                );
              })}
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
              {(
                [
                  { key: 'critical', label: 'Critical', bg: 'var(--sev-critical-bg)', fg: 'var(--sev-critical)', border: 'var(--sev-critical-border)' },
                  { key: 'high', label: 'High', bg: 'var(--sev-high-bg)', fg: 'var(--sev-high)', border: 'var(--sev-high-border)' },
                  { key: 'medium', label: 'Medium', bg: 'var(--sev-medium-bg)', fg: 'var(--sev-medium)', border: 'var(--sev-medium-border)' },
                  { key: 'low', label: 'Low', bg: 'var(--sev-low-bg)', fg: 'var(--sev-low)', border: 'var(--sev-low-border)' },
                  { key: 'informational', label: 'Informational', bg: 'var(--sev-info-bg)', fg: 'var(--sev-info)', border: 'var(--sev-info-border)' },
                ] as const
              ).map((item) => (
                <div
                  key={item.key}
                  className="px-3.5 py-2.5 rounded-lg border flex items-center justify-between"
                  style={{ backgroundColor: item.bg, borderColor: item.border }}
                >
                  <span className="text-[12px] font-medium" style={{ color: item.fg }}>
                    {item.label}
                  </span>
                  <span className="text-[18px] font-semibold font-mono" style={{ color: item.fg }}>
                    {data.severity_counts[item.key] ?? 0}
                  </span>
                </div>
              ))}
            </div>
          </section>

          {/* D. Data Visualizations */}
          <section className="grid grid-cols-1 lg:grid-cols-2 gap-5" aria-label="Security Analytics">
            {/* 1. Vulnerabilities by Severity */}
            <ChartCard title="Vulnerabilities by Severity" subtitle="Distribution across current finding inventory">
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.vulnerabilities_by_severity} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                    <XAxis dataKey="severity" tick={{ fontSize: 12, fill: 'var(--text-secondary)' }} axisLine={false} tickLine={false} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: 'var(--text-secondary)' }} axisLine={false} tickLine={false} />
                    <Tooltip content={<FrostlineTooltip />} cursor={{ fill: 'var(--accent-soft)' }} />
                    <Bar dataKey="count" name="Findings" radius={[6, 6, 0, 0]} maxBarSize={48}>
                      {data.vulnerabilities_by_severity.map((entry) => (
                        <Cell key={entry.key} fill={SEV_CHART_COLORS[entry.key] || 'var(--accent-primary)'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </ChartCard>

            {/* 2. Vulnerability Trends Over Time (Honest Insufficient History Gate) */}
            <ChartCard title="Vulnerability Trends Over Time" subtitle="Historical discovery trajectory across completed scans">
              <div className="h-60">
                {!hasEnoughTrendHistory ? (
                  <div
                    className="h-full rounded-lg border border-dashed flex flex-col items-center justify-center px-6 text-center gap-2"
                    style={{ borderColor: 'var(--border-strong)', backgroundColor: 'var(--bg-secondary)' }}
                  >
                    <AppIcon icon={TrendingUp} variant="feature" style={{ color: 'var(--accent-primary)' }} />
                    <p className="text-[13px] font-medium m-0 max-w-sm" style={{ color: 'var(--text-primary)' }}>
                      Not enough historical scan data to display a trend. Complete additional scans to unlock this insight.
                    </p>
                  </div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={data.vulnerability_trends} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                      <XAxis dataKey="date" tick={{ fontSize: 11.5, fill: 'var(--text-secondary)' }} axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fontSize: 11.5, fill: 'var(--text-secondary)' }} axisLine={false} tickLine={false} />
                      <Tooltip content={<FrostlineTooltip />} />
                      <Legend wrapperStyle={{ fontSize: 12 }} />
                      <Area type="monotone" dataKey="critical" name="Critical" stroke="var(--sev-critical)" fill="var(--sev-critical)" fillOpacity={0.22} strokeWidth={2} />
                      <Area type="monotone" dataKey="high" name="High" stroke="var(--sev-high)" fill="var(--sev-high)" fillOpacity={0.18} strokeWidth={2} />
                      <Area type="monotone" dataKey="medium" name="Medium" stroke="var(--sev-medium)" fill="var(--sev-medium)" fillOpacity={0.14} strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                )}
              </div>
            </ChartCard>

            {/* 3. Findings by OWASP Category */}
            <ChartCard title="Findings by OWASP Category" subtitle="Top mapped security weakness categories">
              <div className="h-64">
                {data.findings_by_owasp.length === 0 ? (
                  <div className="h-full flex items-center justify-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
                    No categorized findings recorded yet.
                  </div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.findings_by_owasp} layout="vertical" margin={{ top: 4, right: 16, left: 10, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" horizontal={false} />
                      <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11.5, fill: 'var(--text-secondary)' }} axisLine={false} tickLine={false} />
                      <YAxis type="category" dataKey="category" width={190} tick={{ fontSize: 11, fill: 'var(--text-secondary)' }} axisLine={false} tickLine={false} />
                      <Tooltip content={<FrostlineTooltip />} cursor={{ fill: 'var(--accent-soft)' }} />
                      <Bar dataKey="count" name="Findings" fill="var(--accent-primary)" radius={[0, 6, 6, 0]} maxBarSize={22} />
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
            </ChartCard>

            {/* 4. Scan Activity */}
            <ChartCard title="Scan Activity" subtitle="Completed vs failed assessment executions">
              <div className="h-64">
                {data.scan_activity.length === 0 ? (
                  <div className="h-full flex items-center justify-center text-[13px]" style={{ color: 'var(--text-muted)' }}>
                    No scan activity recorded yet.
                  </div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.scan_activity} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                      <XAxis dataKey="date" tick={{ fontSize: 11.5, fill: 'var(--text-secondary)' }} axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fontSize: 11.5, fill: 'var(--text-secondary)' }} axisLine={false} tickLine={false} />
                      <Tooltip content={<FrostlineTooltip />} cursor={{ fill: 'var(--accent-soft)' }} />
                      <Legend wrapperStyle={{ fontSize: 12 }} />
                      <Bar dataKey="completed" fill="var(--status-success)" name="Completed" radius={[5, 5, 0, 0]} maxBarSize={36} />
                      <Bar dataKey="failed" fill="var(--sev-high)" name="Failed" radius={[5, 5, 0, 0]} maxBarSize={36} />
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
            </ChartCard>
          </section>

          {/* E & F. Recent Security Activity + Prioritized Recent Findings + Top Affected Applications */}
          <section className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Recent Scans Table */}
            <div className="ss-card p-5 lg:col-span-7 overflow-x-auto">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="fl-card-title">Recent Security Activity</h2>
                  <p className="text-[12.5px] m-0 mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                    Latest assessment runs and risk outcomes
                  </p>
                </div>
                <Link to="/scans" className="text-[12.5px] font-medium no-underline" style={{ color: 'var(--accent-primary)' }}>
                  View all scans
                </Link>
              </div>
              {data.recent_scans.length === 0 ? (
                <div className="text-[13px] py-8 text-center" style={{ color: 'var(--text-muted)' }}>
                  No scans executed yet.
                </div>
              ) : (
                <table className="w-full text-left border-collapse text-[13px]">
                  <thead>
                    <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                      <th className="py-2.5 pr-3 font-medium">Project & Target</th>
                      <th className="py-2.5 pr-3 font-medium">Profile</th>
                      <th className="py-2.5 pr-3 font-medium">Status</th>
                      <th className="py-2.5 pr-3 font-medium">Findings</th>
                      <th className="py-2.5 font-medium text-right">Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recent_scans.map((s) => (
                      <tr key={s.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                        <td className="py-3 pr-3">
                          <Link to={`/scans/${s.id}`} className="font-semibold no-underline hover:underline" style={{ color: 'var(--text-primary)' }}>
                            {s.project_name}
                          </Link>
                          <div className="font-mono text-[11.5px] mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                            {s.target_domain} • {new Date(s.scan_date).toLocaleDateString()}
                          </div>
                        </td>
                        <td className="py-3 pr-3 capitalize text-[12.5px]">{s.scan_profile}</td>
                        <td className="py-3 pr-3">
                          <ScanStatusBadge status={s.status} />
                        </td>
                        <td className="py-3 pr-3 font-mono font-medium">{s.findings_count}</td>
                        <td className="py-3 text-right font-mono font-semibold">{s.risk_score}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            {/* Right Column: Recent Findings + Top Affected Apps */}
            <div className="lg:col-span-5 space-y-5">
              <div className="ss-card p-5">
                <div className="flex items-center justify-between mb-3.5">
                  <h2 className="fl-card-title">Recent Findings</h2>
                  <Link to="/vulnerabilities" className="text-[12.5px] font-medium no-underline" style={{ color: 'var(--accent-primary)' }}>
                    Triage queue
                  </Link>
                </div>
                {!recentFindings?.items.length ? (
                  <div className="text-[13px] py-6 text-center" style={{ color: 'var(--text-muted)' }}>
                    No vulnerabilities detected yet.
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {recentFindings.items.map((f) => (
                      <Link
                        key={f.id}
                        to={`/vulnerabilities/${f.id}`}
                        className="block p-3 rounded-lg border no-underline fl-table-row"
                        style={{ borderColor: 'var(--border-color)', color: 'var(--text-primary)' }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[13px] font-semibold truncate">{f.title}</span>
                          <SeverityBadge severity={f.severity} />
                        </div>
                        <div className="flex items-center justify-between gap-2 mt-1.5 text-[11.5px]">
                          <span className="font-mono truncate" style={{ color: 'var(--text-secondary)' }}>
                            {f.affected_url}
                          </span>
                          <ValidationStatusBadge status={f.validation_status} />
                        </div>
                      </Link>
                    ))}
                  </div>
                )}
              </div>

              <div className="ss-card p-5">
                <h2 className="fl-card-title mb-3">Top Affected Applications</h2>
                {data.top_affected_projects.length === 0 ? (
                  <div className="text-[13px] py-4 text-center" style={{ color: 'var(--text-muted)' }}>
                    No open project vulnerabilities recorded.
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {data.top_affected_projects.map((app) => (
                      <Link
                        key={app.project_id}
                        to={`/projects/${app.project_id}`}
                        className="flex items-center justify-between p-3 rounded-lg border no-underline fl-table-row"
                        style={{ borderColor: 'var(--border-color)', color: 'var(--text-primary)' }}
                      >
                        <div>
                          <div className="text-[13px] font-semibold">{app.project_name}</div>
                          <div className="text-[11px] uppercase font-mono mt-0.5" style={{ color: 'var(--text-muted)' }}>
                            {app.environment}
                          </div>
                        </div>
                        <div className="text-right font-mono text-xs">
                          <div className="font-semibold">{app.open_count} open</div>
                          <div style={{ color: 'var(--sev-critical)' }}>{app.critical_high_count} crit/high</div>
                        </div>
                      </Link>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
