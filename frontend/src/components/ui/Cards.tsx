import type { ReactNode } from 'react';
import type { LucideIcon } from 'lucide-react';
import { AppIcon } from './Icon';

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="fl-page-title">{title}</h1>
        {subtitle && <p className="fl-subtitle mt-1.5">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2.5 flex-wrap">{actions}</div>}
    </div>
  );
}

export function MetricCard({
  label,
  value,
  icon,
  meta,
  accent = false,
  toneColor,
}: {
  label: string;
  value: string | number;
  icon: LucideIcon;
  meta?: string;
  accent?: boolean;
  toneColor?: string;
}) {
  return (
    <div
      className={`ss-card ss-card-interactive p-4 flex flex-col justify-between ${accent ? 'fl-frost-surface' : ''}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[12.5px] font-medium" style={{ color: 'var(--text-secondary)' }}>
          {label}
        </span>
        <span
          className="w-7 h-7 rounded-md flex items-center justify-center border"
          style={{
            backgroundColor: 'var(--bg-secondary)',
            borderColor: 'var(--border-color)',
            color: toneColor || 'var(--accent-primary)',
          }}
        >
          <AppIcon icon={icon} variant="inline" />
        </span>
      </div>
      <div className="mt-3 flex items-baseline justify-between gap-2">
        <div
          className="text-[26px] font-semibold font-mono tracking-tight leading-none"
          style={{ color: toneColor || 'var(--text-primary)' }}
        >
          {value}
        </div>
        {meta && (
          <span className="text-[11.5px] truncate" style={{ color: 'var(--text-muted)' }}>
            {meta}
          </span>
        )}
      </div>
    </div>
  );
}

export function ChartCard({
  title,
  subtitle,
  children,
  className = '',
  rightSlot,
}: {
  title: string;
  subtitle?: string;
  children: ReactNode;
  className?: string;
  rightSlot?: ReactNode;
}) {
  return (
    <div className={`ss-card p-5 flex flex-col ${className}`}>
      <div className="flex items-start justify-between gap-3 mb-4">
        <div>
          <h2 className="fl-card-title">{title}</h2>
          {subtitle && (
            <p className="text-[12.5px] mt-0.5 mb-0" style={{ color: 'var(--text-secondary)' }}>
              {subtitle}
            </p>
          )}
        </div>
        {rightSlot}
      </div>
      <div className="flex-1 min-h-0">{children}</div>
    </div>
  );
}
