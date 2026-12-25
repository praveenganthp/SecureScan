import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ArrowUpDown, Search, ShieldAlert } from 'lucide-react';
import { findingsApi, projectsApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { ConfidenceBadge, EmptyState, LoadingSkeleton, SeverityBadge, ValidationStatusBadge } from '../../components/ui/Badges';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';
import type { Severity } from '../../types/api';

const SEV_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

export function VulnerabilitiesPage() {
  const { selectedProjectId } = useAppStore();
  const [searchParams] = useSearchParams();
  const [projectFilter, setProjectFilter] = useState(selectedProjectId || '');
  const [severity, setSeverity] = useState('');
  const [validationStatus, setValidationStatus] = useState('');
  const [sourceType, setSourceType] = useState('');
  const [scannerFilter, setScannerFilter] = useState('');
  const [owaspFilter, setOwaspFilter] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [search, setSearch] = useState(searchParams.get('search') || '');
  const [sortBy, setSortBy] = useState<'risk' | 'severity' | 'date'>('risk');
  const [sortDir, setSortDir] = useState<'desc' | 'asc'>('desc');

  const { data: projectsData } = useQuery({
    queryKey: ['projects-filter'],
    queryFn: () => projectsApi.list({ page_size: 100 }),
  });

  const effectiveProject = projectFilter || selectedProjectId || undefined;

  const { data, isLoading } = useQuery({
    queryKey: ['findings', effectiveProject, severity, validationStatus, sourceType, search],
    queryFn: () =>
      findingsApi.list({
        project_id: effectiveProject,
        severity: severity || undefined,
        validation_status: validationStatus || undefined,
        source_type: sourceType || undefined,
        search: search || undefined,
        page_size: 100,
      }),
  });

  const scanners = useMemo(
    () => Array.from(new Set((data?.items || []).map((f) => f.scanner_name))).sort(),
    [data?.items],
  );
  const owaspCats = useMemo(
    () => Array.from(new Set((data?.items || []).map((f) => f.owasp_category).filter(Boolean) as string[])).sort(),
    [data?.items],
  );

  const filteredAndSorted = useMemo(() => {
    let list = [...(data?.items || [])];
    if (scannerFilter) list = list.filter((f) => f.scanner_name === scannerFilter);
    if (owaspFilter) list = list.filter((f) => f.owasp_category === owaspFilter);
    if (dateFrom) {
      const ts = new Date(dateFrom).getTime();
      list = list.filter((f) => new Date(f.first_discovered_at).getTime() >= ts);
    }

    list.sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'risk') cmp = a.risk_score - b.risk_score;
      else if (sortBy === 'severity') cmp = (SEV_RANK[a.severity] || 0) - (SEV_RANK[b.severity] || 0);
      else cmp = new Date(a.last_observed_at).getTime() - new Date(b.last_observed_at).getTime();
      return sortDir === 'desc' ? -cmp : cmp;
    });
    return list;
  }, [data?.items, scannerFilter, owaspFilter, dateFrom, sortBy, sortDir]);

  const toggleSort = (col: 'risk' | 'severity' | 'date') => {
    if (sortBy === col) setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'));
    else {
      setSortBy(col);
      setSortDir('desc');
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Vulnerabilities"
        subtitle="Normalized findings across DAST, API, Custom HTTP/TLS, SAST, and SCA engines with severity vs. confidence separation."
      />

      {/* Enterprise Filter Bar */}
      <div className="ss-card p-4 space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="relative">
            <AppIcon
              icon={Search}
              variant="inline"
              className="absolute left-3 top-2.5 pointer-events-none"
              style={{ color: 'var(--text-muted)' }}
            />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search title, endpoint, SEC-ID..."
              className="ss-input pl-9"
            />
          </div>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="ss-input" aria-label="Filter by severity">
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
          <select value={validationStatus} onChange={(e) => setValidationStatus(e.target.value)} className="ss-input" aria-label="Filter by validation status">
            <option value="">All Validation States</option>
            <option value="confirmed">Confirmed</option>
            <option value="potential">Potential</option>
            <option value="needs_manual_review">Needs Manual Review</option>
            <option value="fixed">Fixed</option>
            <option value="reopened">Reopened</option>
            <option value="false_positive">False Positive</option>
            <option value="accepted_risk">Accepted Risk</option>
          </select>
          <select value={projectFilter} onChange={(e) => setProjectFilter(e.target.value)} className="ss-input" aria-label="Filter by project">
            <option value="">All Projects</option>
            {projectsData?.items.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <select value={sourceType} onChange={(e) => setSourceType(e.target.value)} className="ss-input" aria-label="Filter by source">
            <option value="">All Assessment Sources</option>
            <option value="dast">DAST (OWASP ZAP)</option>
            <option value="api">API Security</option>
            <option value="custom">Custom HTTP / TLS</option>
            <option value="sast">SAST (Source Code)</option>
            <option value="sca">SCA (Dependencies)</option>
          </select>
          <select value={scannerFilter} onChange={(e) => setScannerFilter(e.target.value)} className="ss-input" aria-label="Filter by scanner">
            <option value="">All Scanners</option>
            {scanners.map((sc) => (
              <option key={sc} value={sc}>
                {sc}
              </option>
            ))}
          </select>
          <select value={owaspFilter} onChange={(e) => setOwaspFilter(e.target.value)} className="ss-input" aria-label="Filter by OWASP category">
            <option value="">All OWASP Categories</option>
            {owaspCats.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
          <input
            type="date"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            aria-label="Detected after date"
            className="ss-input"
          />
        </div>
      </div>

      {isLoading ? (
        <LoadingSkeleton rows={5} />
      ) : !filteredAndSorted.length ? (
        <EmptyState
          icon={<AppIcon icon={ShieldAlert} variant="feature" />}
          title="No Vulnerabilities Match Filters"
          description="Run an assessment scan or adjust your severity, validation, scanner, or date filters."
        />
      ) : (
        <div className="ss-card overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                <th className="py-3 px-4 font-medium">ID</th>
                <th className="py-3 px-4 font-medium">Vulnerability & Endpoint</th>
                <th className="py-3 px-4 font-medium">
                  <button
                    type="button"
                    onClick={() => toggleSort('severity')}
                    className="inline-flex items-center gap-1 border-0 bg-transparent cursor-pointer uppercase font-medium p-0"
                    style={{ color: 'var(--text-muted)' }}
                  >
                    Severity
                    <AppIcon icon={ArrowUpDown} variant="inline" />
                  </button>
                </th>
                <th className="py-3 px-4 font-medium">Validation</th>
                <th className="py-3 px-4 font-medium">OWASP Category</th>
                <th className="py-3 px-4 font-medium">
                  <button
                    type="button"
                    onClick={() => toggleSort('date')}
                    className="inline-flex items-center gap-1 border-0 bg-transparent cursor-pointer uppercase font-medium p-0"
                    style={{ color: 'var(--text-muted)' }}
                  >
                    Detected
                    <AppIcon icon={ArrowUpDown} variant="inline" />
                  </button>
                </th>
                <th className="py-3 px-4 font-medium text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('risk')}
                    className="inline-flex items-center gap-1 border-0 bg-transparent cursor-pointer uppercase font-medium p-0"
                    style={{ color: 'var(--text-muted)' }}
                  >
                    Risk
                    <AppIcon icon={ArrowUpDown} variant="inline" />
                  </button>
                </th>
              </tr>
            </thead>
            <tbody>
              {filteredAndSorted.map((f) => (
                <tr key={f.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                  <td className="py-3 px-4 font-mono text-xs whitespace-nowrap" style={{ color: 'var(--accent-primary)' }}>
                    {f.finding_key}
                  </td>
                  <td className="py-3 px-4 max-w-md">
                    <Link to={`/vulnerabilities/${f.id}`} className="font-semibold no-underline hover:underline" style={{ color: 'var(--text-primary)' }}>
                      {f.title}
                    </Link>
                    <div className="font-mono text-[11.5px] mt-0.5 truncate" style={{ color: 'var(--text-secondary)' }}>
                      {f.http_method ? `${f.http_method} ` : ''}
                      {f.affected_url}
                    </div>
                  </td>
                  <td className="py-3 px-4 space-x-1.5 whitespace-nowrap">
                    <SeverityBadge severity={f.severity} />
                    <ConfidenceBadge confidence={f.confidence} />
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <ValidationStatusBadge status={f.validation_status} />
                  </td>
                  <td className="py-3 px-4 text-xs max-w-[190px] truncate" style={{ color: 'var(--text-secondary)' }}>
                    {f.owasp_category || f.category}
                  </td>
                  <td className="py-3 px-4 text-xs whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                    {new Date(f.first_discovered_at).toLocaleDateString()}
                  </td>
                  <td className="py-3 px-4 text-right font-mono font-semibold">{f.risk_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
