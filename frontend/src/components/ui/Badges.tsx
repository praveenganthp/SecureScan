import type { ReactNode } from 'react';
import { X } from 'lucide-react';
import { useAppStore } from '../../app/store';
import type { Confidence, ProjectEnvironment, ScanStatus, Severity, ValidationStatus } from '../../types/api';

const SEV_STYLES: Record<Severity, { bg: string; fg: string; border: string; label: string }> = {
  critical: { bg: 'var(--sev-critical-bg)', fg: 'var(--sev-critical)', border: 'var(--sev-critical-border)', label: 'Critical' },
  high: { bg: 'var(--sev-high-bg)', fg: 'var(--sev-high)', border: 'var(--sev-high-border)', label: 'High' },
  medium: { bg: 'var(--sev-medium-bg)', fg: 'var(--sev-medium)', border: 'var(--sev-medium-border)', label: 'Medium' },
  low: { bg: 'var(--sev-low-bg)', fg: 'var(--sev-low)', border: 'var(--sev-low-border)', label: 'Low' },
  informational: { bg: 'var(--sev-info-bg)', fg: 'var(--sev-info)', border: 'var(--sev-info-border)', label: 'Info' },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEV_STYLES[severity] || SEV_STYLES.informational;
  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md text-[11px] font-semibold tracking-wide uppercase border whitespace-nowrap shrink-0"
      style={{ backgroundColor: s.bg, color: s.fg, borderColor: s.border }}
    >
      <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: s.fg }} />
      {s.label}
    </span>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: Confidence }) {
  return (
    <span
      className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium border"
      style={{
        backgroundColor: 'var(--bg-secondary)',
        color: 'var(--text-secondary)',
        borderColor: 'var(--border-color)',
      }}
    >
      {confidence.charAt(0).toUpperCase() + confidence.slice(1)} conf.
    </span>
  );
}

export function StatusIndicator({
  label,
  tone = 'neutral',
  pulse = false,
}: {
  label: string;
  tone?: 'neutral' | 'success' | 'warning' | 'danger' | 'accent';
  pulse?: boolean;
}) {
  const colorMap = {
    neutral: 'var(--text-secondary)',
    success: 'var(--status-success)',
    warning: 'var(--sev-medium)',
    danger: 'var(--sev-critical)',
    accent: 'var(--accent-primary)',
  };
  const color = colorMap[tone];
  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md text-[11.5px] font-medium border capitalize whitespace-nowrap shrink-0"
      style={{
        borderColor: 'var(--border-color)',
        backgroundColor: 'var(--bg-secondary)',
        color,
      }}
    >
      <span
        className={`w-1.5 h-1.5 rounded-full shrink-0 ${pulse ? 'animate-pulse' : ''}`}
        style={{ backgroundColor: color }}
      />
      {label}
    </span>
  );
}

export function ValidationStatusBadge({ status }: { status: ValidationStatus }) {
  const map: Record<ValidationStatus, { label: string; tone: 'neutral' | 'success' | 'warning' | 'danger' | 'accent' }> = {
    confirmed: { label: 'Confirmed', tone: 'danger' },
    potential: { label: 'Potential', tone: 'warning' },
    needs_manual_review: { label: 'Manual Review', tone: 'warning' },
    false_positive: { label: 'False Positive', tone: 'neutral' },
    accepted_risk: { label: 'Accepted Risk', tone: 'accent' },
    fixed: { label: 'Fixed', tone: 'success' },
    reopened: { label: 'Reopened', tone: 'danger' },
  };
  const cfg = map[status] || { label: status, tone: 'neutral' as const };
  return <StatusIndicator label={cfg.label} tone={cfg.tone} />;
}

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const isRunning = !['completed', 'failed', 'cancelled', 'created'].includes(status);
  let tone: 'neutral' | 'success' | 'warning' | 'danger' | 'accent' = 'neutral';
  if (status === 'completed') tone = 'success';
  else if (status === 'failed') tone = 'danger';
  else if (status === 'cancelled') tone = 'warning';
  else if (isRunning) tone = 'accent';

  return <StatusIndicator label={status.replace(/_/g, ' ')} tone={tone} pulse={isRunning} />;
}

export function EnvBadge({ env }: { env: ProjectEnvironment }) {
  const isProd = env === 'production';
  return (
    <span
      className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-semibold uppercase tracking-wider border"
      style={{
        backgroundColor: isProd ? 'var(--sev-critical-bg)' : 'var(--bg-secondary)',
        color: isProd ? 'var(--sev-critical)' : 'var(--text-secondary)',
        borderColor: isProd ? 'var(--sev-critical-border)' : 'var(--border-color)',
      }}
    >
      {env}
    </span>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="ss-card p-10 text-center flex flex-col items-center justify-center gap-3">
      <div
        className="w-11 h-11 rounded-xl flex items-center justify-center border"
        style={{
          backgroundColor: 'var(--bg-secondary)',
          borderColor: 'var(--border-color)',
          color: 'var(--accent-primary)',
        }}
      >
        {icon}
      </div>
      <div className="max-w-md">
        <h3 className="fl-card-title text-[15px]">{title}</h3>
        <p className="text-[13px] mt-1.5 mb-0" style={{ color: 'var(--text-secondary)' }}>
          {description}
        </p>
      </div>
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function LoadingSkeleton({ rows = 3 }: { rows?: number }) {
  return (
    <div className="ss-card p-5 space-y-3" aria-busy="true" aria-label="Loading">
      <div className="fl-skeleton h-5 w-48" />
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="fl-skeleton h-10 w-full" />
      ))}
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  danger = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/45 backdrop-blur-[2px]" role="dialog" aria-modal="true">
      <div className="ss-card max-w-md w-full p-6 space-y-4" style={{ backgroundColor: 'var(--bg-elevated)' }}>
        <div>
          <h3 className="fl-card-title">{title}</h3>
          <p className="text-[13px] mt-1.5 mb-0" style={{ color: 'var(--text-secondary)' }}>
            {description}
          </p>
        </div>
        <div className="flex justify-end gap-2.5 pt-2">
          <button type="button" onClick={onCancel} className="ss-btn-secondary">
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className="ss-btn-primary"
            style={danger ? { backgroundColor: 'var(--sev-critical)', color: '#fff' } : undefined}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function ToastRegion() {
  const { toasts, dismissToast } = useAppStore();
  if (!toasts.length) return null;
  return (
    <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none">
      {toasts.map((t) => (
        <div
          key={t.id}
          className="ss-card p-3.5 shadow-lg pointer-events-auto flex items-start justify-between gap-3"
          style={{
            backgroundColor: 'var(--bg-elevated)',
            borderColor:
              t.variant === 'error'
                ? 'var(--sev-critical-border)'
                : t.variant === 'success'
                  ? 'var(--status-success-border)'
                  : 'var(--border-frost)',
          }}
        >
          <div className="min-w-0">
            <div className="text-[13px] font-semibold">{t.title}</div>
            {t.description && (
              <div className="text-[12px] mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                {t.description}
              </div>
            )}
          </div>
          <button
            onClick={() => dismissToast(t.id)}
            className="p-0.5 rounded border-0 bg-transparent cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
            aria-label="Dismiss notification"
          >
            <X size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}
