import { Link, useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Radar } from 'lucide-react';
import { findingsApi, projectsApi, scansApi } from '../../services/api';
import { EnvBadge, LoadingSkeleton, ScanStatusBadge, SeverityBadge, ValidationStatusBadge } from '../../components/ui/Badges';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';

export function ProjectDetailPage() {
  const { projectId = '' } = useParams();

  const { data: project } = useQuery({
    queryKey: ['project', projectId],
    queryFn: () => projectsApi.get(projectId),
    enabled: Boolean(projectId),
  });

  const { data: scans } = useQuery({
    queryKey: ['project-scans', projectId],
    queryFn: () => scansApi.list({ project_id: projectId, page_size: 20 }),
    enabled: Boolean(projectId),
  });

  const { data: findings } = useQuery({
    queryKey: ['project-findings', projectId],
    queryFn: () => findingsApi.list({ project_id: projectId, page_size: 30 }),
    enabled: Boolean(projectId),
  });

  if (!project) {
    return <LoadingSkeleton rows={4} />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title={project.name}
        subtitle={project.description || `Authorized target domains: ${project.target_domains.join(', ') || 'Not specified'}`}
        actions={
          <>
            <EnvBadge env={project.environment} />
            <Link to={`/scans/new?projectId=${project.id}`} className="ss-btn-primary no-underline">
              <AppIcon icon={Radar} variant="action" />
              New Scan for Project
            </Link>
          </>
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="ss-card p-5">
          <h2 className="fl-card-title mb-3.5">Scan History ({scans?.total ?? 0})</h2>
          {!scans?.items.length ? (
            <div className="text-[13px] py-8 text-center" style={{ color: 'var(--text-muted)' }}>
              No scans run for this project yet.
            </div>
          ) : (
            <div className="space-y-2.5">
              {scans.items.map((s) => (
                <Link
                  key={s.id}
                  to={`/scans/${s.id}`}
                  className="flex items-center justify-between p-3 rounded-lg border no-underline fl-table-row"
                  style={{ borderColor: 'var(--border-color)', color: 'var(--text-primary)' }}
                >
                  <div className="min-w-0 pr-2">
                    <div className="text-[13px] font-semibold truncate">{s.name}</div>
                    <div className="text-[11.5px] font-mono truncate mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                      {s.target_url}
                    </div>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <ScanStatusBadge status={s.status} />
                    <span className="font-mono text-xs font-semibold">{s.risk_score}</span>
                  </div>
                </Link>
              ))}
            </div>
          )}
        </div>

        <div className="ss-card p-5">
          <h2 className="fl-card-title mb-3.5">Project Vulnerabilities ({findings?.total ?? 0})</h2>
          {!findings?.items.length ? (
            <div className="text-[13px] py-8 text-center" style={{ color: 'var(--text-muted)' }}>
              No findings recorded for this project.
            </div>
          ) : (
            <div className="space-y-2.5">
              {findings.items.map((f) => (
                <Link
                  key={f.id}
                  to={`/vulnerabilities/${f.id}`}
                  className="flex items-center justify-between p-3 rounded-lg border no-underline fl-table-row"
                  style={{ borderColor: 'var(--border-color)', color: 'var(--text-primary)' }}
                >
                  <div className="min-w-0 pr-2">
                    <div className="text-[13px] font-semibold truncate">{f.title}</div>
                    <div className="text-[11.5px] font-mono truncate mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                      {f.affected_url}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <SeverityBadge severity={f.severity} />
                    <ValidationStatusBadge status={f.validation_status} />
                  </div>
                </Link>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
