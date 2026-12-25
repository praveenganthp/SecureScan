import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Archive, FolderKanban, Plus, Trash2 } from 'lucide-react';
import { projectsApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { ConfirmDialog, EmptyState, EnvBadge, LoadingSkeleton } from '../../components/ui/Badges';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';
import type { Project, ProjectEnvironment } from '../../types/api';

export function ProjectsPage() {
  const qc = useQueryClient();
  const { pushToast } = useAppStore();
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [environment, setEnvironment] = useState<ProjectEnvironment>('staging');
  const [domainsInput, setDomainsInput] = useState('');
  const [scopeSummary, setScopeSummary] = useState('');
  const [error, setError] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<Project | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list({ page_size: 100 }),
  });

  const createMut = useMutation({
    mutationFn: () =>
      projectsApi.create({
        name,
        description: description || undefined,
        environment,
        target_domains: domainsInput
          .split(',')
          .map((d) => d.trim())
          .filter(Boolean),
        authorized_scope_summary: scopeSummary || undefined,
      }),
    onSuccess: () => {
      pushToast({ title: 'Project created', description: name, variant: 'success' });
      qc.invalidateQueries({ queryKey: ['projects'] });
      qc.invalidateQueries({ queryKey: ['projects-selector'] });
      setShowCreate(false);
      setName('');
      setDescription('');
      setDomainsInput('');
      setScopeSummary('');
      setError('');
    },
    onError: (err: any) => setError(err?.response?.data?.detail || 'Failed to create project'),
  });

  const archiveMut = useMutation({
    mutationFn: (id: string) => projectsApi.update(id, { is_archived: true }),
    onSuccess: () => {
      pushToast({ title: 'Project archived', variant: 'info' });
      qc.invalidateQueries({ queryKey: ['projects'] });
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => projectsApi.remove(id),
    onSuccess: () => {
      pushToast({ title: 'Project deleted', variant: 'info' });
      setDeleteTarget(null);
      qc.invalidateQueries({ queryKey: ['projects'] });
      qc.invalidateQueries({ queryKey: ['projects-selector'] });
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Projects"
        subtitle="Manage authorized applications, environments, target domains, and assessment policies."
        actions={
          <button className="ss-btn-primary" onClick={() => setShowCreate((v) => !v)}>
            <AppIcon icon={Plus} variant="action" />
            Create Project
          </button>
        }
      />

      {showCreate && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMut.mutate();
          }}
          className="ss-card fl-frost-surface p-6 space-y-4"
        >
          <h2 className="fl-card-title">New Application Security Project</h2>
          {error && (
            <div className="text-xs p-3 rounded-lg border" style={{ color: 'var(--sev-critical)', borderColor: 'var(--sev-critical-border)', backgroundColor: 'var(--sev-critical-bg)' }}>
              {error}
            </div>
          )}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="fl-label block mb-1.5">Project Name</label>
              <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Customer Billing Portal" className="ss-input" />
            </div>
            <div>
              <label className="fl-label block mb-1.5">Environment</label>
              <select value={environment} onChange={(e) => setEnvironment(e.target.value as ProjectEnvironment)} className="ss-input">
                <option value="development">Development</option>
                <option value="staging">Staging</option>
                <option value="production">Production (Extra safeguards)</option>
              </select>
            </div>
            <div>
              <label className="fl-label block mb-1.5">Authorized Target Domains (comma-separated)</label>
              <input
                value={domainsInput}
                onChange={(e) => setDomainsInput(e.target.value)}
                placeholder="staging.example.com, api-staging.example.com"
                className="ss-input font-mono"
              />
            </div>
            <div>
              <label className="fl-label block mb-1.5">Authorized Scope Summary</label>
              <input
                value={scopeSummary}
                onChange={(e) => setScopeSummary(e.target.value)}
                placeholder="Approved web portal & /api/v1 endpoints excluding billing"
                className="ss-input"
              />
            </div>
          </div>
          <div>
            <label className="fl-label block mb-1.5">Description</label>
            <textarea
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="ss-input"
              placeholder="Application context, owner team, and testing notes"
            />
          </div>
          <div className="flex items-center gap-2.5">
            <button type="submit" disabled={createMut.isPending} className="ss-btn-primary">
              {createMut.isPending ? 'Creating...' : 'Save Project'}
            </button>
            <button type="button" onClick={() => setShowCreate(false)} className="ss-btn-secondary">
              Cancel
            </button>
          </div>
        </form>
      )}

      {isLoading ? (
        <LoadingSkeleton rows={4} />
      ) : !data?.items.length ? (
        <EmptyState
          icon={<AppIcon icon={FolderKanban} variant="feature" />}
          title="No Projects Created"
          description="Create a project to register authorized target domains, authentication profiles, and security scans."
          action={
            <button className="ss-btn-primary" onClick={() => setShowCreate(true)}>
              <AppIcon icon={Plus} variant="action" />
              Create Project
            </button>
          }
        />
      ) : (
        <div className="ss-card overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                <th className="py-3 px-4 font-medium">Project</th>
                <th className="py-3 px-4 font-medium">Environment</th>
                <th className="py-3 px-4 font-medium">Authorized Domains</th>
                <th className="py-3 px-4 font-medium">Scans</th>
                <th className="py-3 px-4 font-medium">Open Vulns</th>
                <th className="py-3 px-4 font-medium">Last Scan</th>
                <th className="py-3 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((p) => (
                <tr key={p.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                  <td className="py-3.5 px-4">
                    <Link to={`/projects/${p.id}`} className="font-semibold no-underline hover:underline" style={{ color: 'var(--text-primary)' }}>
                      {p.name}
                    </Link>
                    {p.description && (
                      <div className="text-[12px] mt-0.5 truncate max-w-xs" style={{ color: 'var(--text-secondary)' }}>
                        {p.description}
                      </div>
                    )}
                  </td>
                  <td className="py-3.5 px-4">
                    <EnvBadge env={p.environment} />
                  </td>
                  <td className="py-3.5 px-4 font-mono text-xs" style={{ color: 'var(--text-secondary)' }}>
                    {p.target_domains.join(', ') || '—'}
                  </td>
                  <td className="py-3.5 px-4 font-mono">{p.scan_count}</td>
                  <td className="py-3.5 px-4 font-mono font-semibold">{p.open_vulnerabilities_count}</td>
                  <td className="py-3.5 px-4 text-xs" style={{ color: 'var(--text-secondary)' }}>
                    {p.last_scan_at ? new Date(p.last_scan_at).toLocaleString() : 'Never'}
                  </td>
                  <td className="py-3.5 px-4 text-right space-x-2 whitespace-nowrap">
                    <button
                      className="ss-btn-secondary py-1.5 px-2 text-xs"
                      title="Archive project"
                      aria-label={`Archive ${p.name}`}
                      onClick={() => archiveMut.mutate(p.id)}
                    >
                      <AppIcon icon={Archive} variant="inline" />
                    </button>
                    <button
                      className="ss-btn-secondary py-1.5 px-2 text-xs"
                      style={{ color: 'var(--sev-critical)', borderColor: 'var(--sev-critical-border)' }}
                      title="Delete project"
                      aria-label={`Delete ${p.name}`}
                      onClick={() => setDeleteTarget(p)}
                    >
                      <AppIcon icon={Trash2} variant="inline" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title={`Delete project "${deleteTarget?.name || ''}"?`}
        description="This permanently removes the project, scan configurations, discovered assets, and associated vulnerability records."
        confirmLabel="Delete Project"
        danger
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) deleteMut.mutate(deleteTarget.id);
        }}
      />
    </div>
  );
}
