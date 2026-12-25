import type { LucideIcon } from 'lucide-react';

export type IconVariant = 'nav' | 'inline' | 'action' | 'feature';

const SIZE_MAP: Record<IconVariant, number> = {
  nav: 18,
  inline: 16,
  action: 18,
  feature: 22,
};

export function AppIcon({
  icon: IconComponent,
  variant = 'inline',
  className = '',
  style,
}: {
  icon: LucideIcon;
  variant?: IconVariant;
  className?: string;
  style?: React.CSSProperties;
}) {
  return (
    <IconComponent
      size={SIZE_MAP[variant]}
      strokeWidth={1.8}
      className={`shrink-0 ${className}`}
      style={style}
      aria-hidden="true"
    />
  );
}
