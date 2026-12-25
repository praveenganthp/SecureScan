import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GitCompare, RefreshCw, Wrench } from 'lucide-react';
import { findingsApi, integrationsApi, scansApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { LoadingSkeleton, SeverityBadge, ValidationStatusBadge } from '../../components/ui/Badges';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';

type RemediationLane = 'all' | 'open' | 'in_progress' | 'retest_required' | 'fixed' | 'reopened' | 'accepted_risk';

export function RemediationPage() {
  const qc = useQueryClient();
  const { selectedProjectId, pushToast } = useAppStore();
  const [baselineId, setBaselineId] = useState('');
  const [currentId, setCurrentId] = useState('');
  const [lane, setLane] = useState<RemediationLane>('all');
  const [assigneeFilter, setAssigneeFilter] = useState('');

  const { data: findings, isLoading } = useQuery({
    queryKey: ['remediation-findings', selectedProjectId],
    queryFn: () => findingsApi.list({ project_id: selectedProjectId || undefined, page_size: 100 }),
  });

  const { data: scans } = useQuery({
    queryKey: ['remediation-scans', selectedProjectId],
    queryFn: () => scansApi.list({ project_id: selectedProjectId || undefined, page_size: 50 }),
  });

  const { data: users } = useQuery({
    queryKey: ['remediation-users'],
    queryFn: () => integrationsApi.listUsers(),
  });

  const { data: comparison, refetch: runCompare, isFetching: comparing } = useQuery({
    queryKey: ['scan-compare', baselineId, currentId],
    queryFn: () => scansApi.compare(baselineId, currentId),
    enabled: false,
  });

  const retestMut = useMutation({
    mutationFn: (findingId: string) => findingsApi.retest(findingId),
    onSuccess: (res: any) => {
      pushToast({
        title: `Retest completed (${res.outcome})`,
        variant: res.outcome === 'fixed' ? 'success' : 'warning',
      });
      qc.invalidateQueries({ queryKey: ['remediation-findings'] });
    },
  });

  const allItems = useMemo(
    () => (findings?.items || []).filter((f) => f.validation_status !== 'false_positive'),
    [findings?.items],
  );

  const counts = useMemo(() => {
    const map: Record<RemediationLane, number> = {
      all: allItems.length,
      open: 0,
      in_progress: 0,
      retest_required: 0,
      fixed: 0,
      reopened: 0,
      accepted_risk: 0,
    };
    for (const f of allItems) {
      if (f.validation_status === 'fixed') map.fixed += 1;
      else if (f.validation_status === 'reopened') map.reopened += 1;
      else if (f.validation_status === 'accepted_risk') map.accepted_risk += 1;
      else {
        map.open += 1;
        if (f.assigned_to) map.in_progress += 1;
        if (f.retest_status === 'still_open' || f.validation_status === 'needs_manual_review') {
          map.retest_required += 1;
        }
      }
    }
    return map;
  }, [allItems]);

  const filtered = useMemo(() => {
    return allItems.filter((f) => {
      if (assigneeFilter === 'unassigned' && f.assigned_to) return false;
      if (assigneeFilter && assigneeFilter !== 'unassigned' && f.assigned_to !== assigneeFilter) return false;
      if (lane === 'fixed') return f.validation_status === 'fixed';
      if (lane === 'reopened') return f.validation_status === 'reopened';
      if (lane === 'accepted_risk') return f.validation_status === 'accepted_risk';
      if (lane === 'open') return ['confirmed', 'potential', 'needs_manual_review'].includes(f.validation_status);
      if (lane === 'in_progress') return Boolean(f.assigned_to) && f.validation_status !== 'fixed';
      if (lane === 'retest_required') return f.retest_status === 'still_open' || f.validation_status === 'needs_manual_review';
      return true;
    });
  }, [allItems, lane, assigneeFilter]);

  const laneTabs: Array<{ key: RemediationLane; label: string }> = [
    { key: 'all', label: 'All Actionable' },
    { key: 'open', label: 'Open' },
    { key: 'in_progress', label: 'In Progress' },
    { key: 'retest_required', label: 'Retest Required' },
    { key: 'fixed', label: 'Fixed' },
    { key: 'reopened', label: 'Reopened' },
    { key: 'accepted_risk', label: 'Accepted Risk' },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Remediation & Scan Comparison"
        subtitle="Coordinate developer fixes, trigger targeted verification retests, and diff security posture across scans."
      />

      {/* Scan-to-Scan Comparison */}
      <section className="ss-card fl-frost-surface p-5 space-y-4">
        <h2 className="fl-card-title flex items-center gap-2">
          <AppIcon icon={GitCompare} variant="inline" style={{ color: 'var(--accent-primary)' }} />
          Scan-to-Scan Diff Comparison
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5 items-end">
          <div>
            <label className="fl-label block mb-1.5">Baseline Scan</label>
            <select value={baselineId} onChange={(e) => setBaselineId(e.target.value)} className="ss-input">
              <option value="">Select baseline scan...</option>
              {scans?.items.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({new Date(s.created_at).toLocaleDateString()})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="fl-label block mb-1.5">Current / Retest Scan</label>
            <select value={currentId} onChange={(e) => setCurrentId(e.target.value)} className="ss-input">
              <option value="">Select current scan...</option>
              {scans?.items.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({new Date(s.created_at).toLocaleDateString()})
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            disabled={!baselineId || !currentId || comparing}
            onClick={() => runCompare()}
            className="ss-btn-primary justify-center"
          >
            {comparing ? 'Comparing...' : 'Compare Scans'}
          </button>
        </div>

        {comparison && (
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3 pt-2">
            {[
              { label: 'Risk Score Delta', val: comparison.risk_score_delta > 0 ? `+${comparison.risk_score_delta}` : comparison.risk_score_delta, color: 'var(--text-primary)' },
              { label: 'Fixed Findings', val: comparison.fixed_findings.length, color: 'var(--status-success)' },
              { label: 'Still Open', val: comparison.still_open_findings.length, color: 'var(--sev-medium)' },
              { label: 'Reopened', val: comparison.reopened_findings.length, color: 'var(--sev-critical)' },
              { label: 'Newly Discovered', val: comparison.newly_discovered_findings.length, color: 'var(--sev-high)' },
            ].map((stat) => (
              <div key={stat.label} className="p-3.5 rounded-lg border" style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-surface)' }}>
                <div className="text-[11.5px] font-medium" style={{ color: stat.color }}>
                  {stat.label}
                </div>
                <div className="text-[22px] font-mono font-semibold mt-1">{stat.val}</div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Remediation Workflow Lanes & Assignee Filter */}
      <section className="ss-card overflow-hidden">
        <div className="p-4 border-b flex flex-wrap items-center justify-between gap-3" style={{ borderColor: 'var(--border-color)' }}>
          <div className="flex flex-wrap items-center gap-1.5">
            {laneTabs.map((t) => {
              const active = lane === t.key;
              return (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => setLane(t.key)}
                  className="px-3 py-1.5 rounded-lg text-[12.5px] font-medium border-0 cursor-pointer transition-colors"
                  style={{
                    backgroundColor: active ? 'var(--accent-soft)' : 'transparent',
                    color: active ? 'var(--accent-primary)' : 'var(--text-secondary)',
                  }}
                >
                  {t.label} <span className="font-mono text-[11px] ml-1">({counts[t.key]})</span>
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2">
            <AppIcon icon={Wrench} variant="inline" style={{ color: 'var(--text-muted)' }} />
            <select
              value={assigneeFilter}
              onChange={(e) => setAssigneeFilter(e.target.value)}
              aria-label="Filter by assignee"
              className="ss-input w-48 py-1.5 text-xs"
            >
              <option value="">All Assignees</option>
              <option value="unassigned">Unassigned Only</option>
              {users?.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.full_name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {isLoading ? (
          <div className="p-4">
            <LoadingSkeleton rows={4} />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                  <th className="py-3 px-4 font-medium">ID</th>
                  <th className="py-3 px-4 font-medium">Finding & Endpoint</th>
                  <th className="py-3 px-4 font-medium">Severity</th>
                  <th className="py-3 px-4 font-medium">Workflow State</th>
                  <th className="py-3 px-4 font-medium">Assignee</th>
                  <th className="py-3 px-4 font-medium text-right">Verification</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                      No findings in this remediation workflow lane.
                    </td>
                  </tr>
                ) : (
                  filtered.map((f) => (
                    <tr key={f.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                      <td className="py-3 px-4 font-mono text-xs" style={{ color: 'var(--accent-primary)' }}>
                        {f.finding_key}
                      </td>
                      <td className="py-3 px-4">
                        <Link to={`/vulnerabilities/${f.id}`} className="font-semibold no-underline hover:underline" style={{ color: 'var(--text-primary)' }}>
                          {f.title}
                        </Link>
                        <div className="font-mono text-[11.5px] mt-0.5 truncate max-w-md" style={{ color: 'var(--text-secondary)' }}>
                          {f.affected_url}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className="py-3 px-4">
                        <ValidationStatusBadge status={f.validation_status} />
                      </td>
                      <td className="py-3 px-4 text-xs">{f.assignee_name || 'Unassigned'}</td>
                      <td className="py-3 px-4 text-right">
                        <button
                          onClick={() => retestMut.mutate(f.id)}
                          disabled={retestMut.isPending}
                          className="ss-btn-secondary py-1.5 px-2.5 text-xs"
                        >
                          <AppIcon icon={RefreshCw} variant="inline" />
                          Retest
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
