import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Eye, FileText, X } from 'lucide-react';
import { reportsApi, scansApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { EmptyState, LoadingSkeleton } from '../../components/ui/Badges';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';
import type { ReportFormat, ScanReport } from '../../types/api';

export function ReportsPage() {
  const qc = useQueryClient();
  const { selectedProjectId, pushToast } = useAppStore();
  const [scanId, setScanId] = useState('');
  const [format, setFormat] = useState<ReportFormat>('pdf');
  const [classification, setClassification] = useState('CONFIDENTIAL');
  const [previewReport, setPreviewReport] = useState<ScanReport | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [previewText, setPreviewText] = useState<string | null>(null);

  const { data: reports, isLoading } = useQuery({
    queryKey: ['reports', selectedProjectId],
    queryFn: () => reportsApi.list({ project_id: selectedProjectId || undefined, page_size: 50 }),
  });

  const { data: scans } = useQuery({
    queryKey: ['scans-for-report', selectedProjectId],
    queryFn: () => scansApi.list({ project_id: selectedProjectId || undefined, page_size: 50 }),
  });

  const genMut = useMutation({
    mutationFn: () => reportsApi.generate({ scan_id: scanId, report_format: format, classification }),
    onSuccess: (rep) => {
      pushToast({ title: 'Report generated', description: rep.report_identifier, variant: 'success' });
      qc.invalidateQueries({ queryKey: ['reports'] });
    },
  });

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  const handleDownload = async (reportId: string, filename: string) => {
    const blob = await reportsApi.downloadBlob(reportId);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handlePreview = async (report: ScanReport) => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setPreviewUrl(null);
    setPreviewText(null);
    setPreviewReport(report);

    const blob = await reportsApi.downloadBlob(report.id);
    if (report.report_format === 'pdf' || report.report_format === 'html') {
      const typed = new Blob([blob], {
        type: report.report_format === 'pdf' ? 'application/pdf' : 'text/html',
      });
      setPreviewUrl(URL.createObjectURL(typed));
    } else {
      setPreviewText(await blob.text());
    }
  };

  const scanMap = new Map((scans?.items || []).map((s) => [s.id, s]));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Assessment Reports"
        subtitle="Generate and preview audit-grade PDF, HTML, CSV, and JSON reports directly from stored scan telemetry."
      />

      {/* Generator Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (scanId) genMut.mutate();
        }}
        className="ss-card fl-frost-surface p-5 grid grid-cols-1 md:grid-cols-4 gap-3.5 items-end"
      >
        <div>
          <label className="fl-label block mb-1.5">Assessment Scan</label>
          <select required value={scanId} onChange={(e) => setScanId(e.target.value)} className="ss-input">
            <option value="">Choose a scan...</option>
            {scans?.items.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.status})
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="fl-label block mb-1.5">Format</label>
          <select value={format} onChange={(e) => setFormat(e.target.value as ReportFormat)} className="ss-input">
            <option value="pdf">Enterprise PDF Audit Report</option>
            <option value="html">Standalone HTML Report</option>
            <option value="csv">Findings CSV Export</option>
            <option value="json">Machine-Readable JSON</option>
          </select>
        </div>
        <div>
          <label className="fl-label block mb-1.5">Classification</label>
          <select value={classification} onChange={(e) => setClassification(e.target.value)} className="ss-input">
            <option value="CONFIDENTIAL">CONFIDENTIAL</option>
            <option value="INTERNAL USE ONLY">INTERNAL USE ONLY</option>
            <option value="RESTRICTED">RESTRICTED</option>
          </select>
        </div>
        <button type="submit" disabled={!scanId || genMut.isPending} className="ss-btn-primary justify-center">
          <AppIcon icon={FileText} variant="action" />
          {genMut.isPending ? 'Generating...' : 'Generate Report'}
        </button>
      </form>

      {isLoading ? (
        <LoadingSkeleton rows={4} />
      ) : !reports?.items.length ? (
        <EmptyState
          icon={<AppIcon icon={FileText} variant="feature" />}
          title="No Reports Generated Yet"
          description="Select a completed scan above to generate a professional security assessment report."
        />
      ) : (
        <div className="ss-card overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                <th className="py-3 px-4 font-medium">Report ID</th>
                <th className="py-3 px-4 font-medium">Title & Target</th>
                <th className="py-3 px-4 font-medium">Project</th>
                <th className="py-3 px-4 font-medium">Findings Summary</th>
                <th className="py-3 px-4 font-medium">Format</th>
                <th className="py-3 px-4 font-medium">Assessment Date</th>
                <th className="py-3 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {reports.items.map((r) => {
                const snap = (r.summary_snapshot || {}) as Record<string, any>;
                const linkedScan = scanMap.get(r.scan_id);
                return (
                  <tr key={r.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                    <td className="py-3.5 px-4 font-mono text-xs" style={{ color: 'var(--accent-primary)' }}>
                      {r.report_identifier}
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="font-semibold">{r.title}</div>
                      {linkedScan && (
                        <div className="font-mono text-[11.5px] mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                          {linkedScan.target_url}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-4">{r.project_name || '—'}</td>
                    <td className="py-3.5 px-4 font-mono text-xs" style={{ color: 'var(--text-secondary)' }}>
                      {typeof snap.total_findings === 'number'
                        ? `${snap.total_findings} findings (Risk ${snap.risk_score ?? 0})`
                        : 'Stored snapshot'}
                    </td>
                    <td className="py-3.5 px-4 uppercase font-mono text-xs">{r.report_format}</td>
                    <td className="py-3.5 px-4 text-xs" style={{ color: 'var(--text-secondary)' }}>
                      {new Date(r.created_at).toLocaleString()}
                    </td>
                    <td className="py-3.5 px-4 text-right space-x-2 whitespace-nowrap">
                      <button onClick={() => handlePreview(r)} className="ss-btn-secondary py-1.5 px-2.5 text-xs">
                        <AppIcon icon={Eye} variant="inline" />
                        Preview
                      </button>
                      <button
                        onClick={() => handleDownload(r.id, `${r.report_identifier}.${r.report_format}`)}
                        className="ss-btn-secondary py-1.5 px-2.5 text-xs"
                      >
                        <AppIcon icon={Download} variant="inline" />
                        Download
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Inline PDF / HTML / JSON Report Preview Panel */}
      {previewReport && (
        <div className="ss-card p-5 space-y-3">
          <div className="flex items-center justify-between border-b pb-3" style={{ borderColor: 'var(--border-color)' }}>
            <div>
              <h2 className="fl-card-title">
                Report Preview — {previewReport.report_identifier} ({previewReport.report_format.toUpperCase()})
              </h2>
              <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                {previewReport.title}
              </p>
            </div>
            <button
              onClick={() => {
                setPreviewReport(null);
                if (previewUrl) URL.revokeObjectURL(previewUrl);
                setPreviewUrl(null);
                setPreviewText(null);
              }}
              className="ss-btn-secondary py-1 px-2.5 text-xs"
            >
              <AppIcon icon={X} variant="inline" />
              Close Preview
            </button>
          </div>
          {previewUrl && (
            <iframe
              title={`Preview ${previewReport.report_identifier}`}
              src={previewUrl}
              className="w-full h-[640px] rounded-lg border"
              style={{ borderColor: 'var(--border-color)' }}
            />
          )}
          {previewText !== null && (
            <pre className="p-4 rounded-lg text-xs overflow-auto max-h-[520px] m-0" style={{ backgroundColor: 'var(--bg-secondary)' }}>
              {previewText}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
