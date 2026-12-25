import type { ReactNode } from 'react';

interface FrostedComposerProps {
  children: ReactNode;
  className?: string;
  subtle?: boolean;
}

/**
 * Signature Frostline snow-dust & crystalline border container.
 * Uses lightweight SVG contours, fine corner frost veins, and subtle CSS particles
 * without obscuring text or interactive controls.
 */
export function FrostedComposer({ children, className = '', subtle = false }: FrostedComposerProps) {
  return (
    <div className={`fl-composer ${className}`}>
      {/* Delicate upper-edge snow accumulation contour */}
      <svg
        className="fl-composer-snow-cap"
        viewBox="0 0 800 12"
        preserveAspectRatio="none"
        aria-hidden="true"
      >
        <defs>
          <linearGradient id="flSnowCapGrad" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="var(--accent-frost)" stopOpacity="0.15" />
            <stop offset="18%" stopColor="var(--frost-snow-fill)" stopOpacity="0.98" />
            <stop offset="50%" stopColor="var(--accent-frost)" stopOpacity="0.9" />
            <stop offset="82%" stopColor="var(--frost-snow-fill)" stopOpacity="0.98" />
            <stop offset="100%" stopColor="var(--accent-frost)" stopOpacity="0.15" />
          </linearGradient>
        </defs>
        <path
          d="M 0 6 Q 60 1, 140 5 T 310 4 T 500 5 T 670 3 T 800 6 L 800 10 L 0 10 Z"
          fill="url(#flSnowCapGrad)"
        />
        <path
          d="M 24 6 Q 110 2, 220 5 T 440 4 T 660 4 T 776 6"
          fill="none"
          stroke="var(--frost-crystal-stroke)"
          strokeWidth="0.9"
        />
      </svg>

      {/* Crystalline corner frost veins + snow dust particles */}
      <div className="fl-composer-crystals" aria-hidden="true">
        {/* Top-left subtle ice crystal vein */}
        <svg
          width="88"
          height="52"
          viewBox="0 0 88 52"
          style={{ position: 'absolute', top: 0, left: 0, opacity: subtle ? 0.35 : 0.65 }}
        >
          <path
            d="M 2 2 L 24 14 M 12 8 L 16 2 M 12 8 L 6 19 M 24 14 L 38 16 M 24 14 L 26 26"
            stroke="var(--frost-crystal-stroke)"
            strokeWidth="0.85"
            fill="none"
            strokeLinecap="round"
          />
        </svg>

        {/* Top-right subtle ice crystal vein */}
        <svg
          width="96"
          height="52"
          viewBox="0 0 96 52"
          style={{ position: 'absolute', top: 0, right: 0, opacity: subtle ? 0.35 : 0.65 }}
        >
          <path
            d="M 94 3 L 70 14 M 82 9 L 76 2 M 82 9 L 87 20 M 70 14 L 54 15 M 70 14 L 66 27"
            stroke="var(--frost-crystal-stroke)"
            strokeWidth="0.85"
            fill="none"
            strokeLinecap="round"
          />
        </svg>

        {/* Soft atmospheric blue-white top reflection */}
        <div
          style={{
            position: 'absolute',
            top: 0,
            left: '12%',
            right: '12%',
            height: '38px',
            background: 'radial-gradient(ellipse at 50% 0%, var(--frost-glow), transparent 75%)',
          }}
        />

        {/* Restrained snow dust micro-particles */}
        {!subtle && (
          <>
            <span className="fl-snow-particle" style={{ width: 3, height: 3, top: 9, left: '14%', animationDelay: '0s' }} />
            <span className="fl-snow-particle" style={{ width: 2, height: 2, top: 16, left: '34%', animationDelay: '1.4s' }} />
            <span className="fl-snow-particle" style={{ width: 2.5, height: 2.5, top: 10, right: '22%', animationDelay: '2.6s' }} />
            <span className="fl-snow-particle" style={{ width: 2, height: 2, top: 20, right: '9%', animationDelay: '3.8s' }} />
          </>
        )}
      </div>

      <div className="relative z-10">{children}</div>
    </div>
  );
}
