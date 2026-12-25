import { Link, NavLink } from 'react-router-dom';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  FileText,
  FolderKanban,
  LayoutDashboard,
  Plug,
  Radar,
  Settings,
  ShieldAlert,
  Wrench,
  X,
} from 'lucide-react';
import { useAppStore } from '../app/store';
import { AppIcon } from '../components/ui/Icon';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/projects', label: 'Projects', icon: FolderKanban },
  { to: '/scans/new', label: 'New Scan', icon: Radar },
  { to: '/scans', label: 'Scan History', icon: Activity, end: true },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/remediation', label: 'Remediation', icon: Wrench },
  { to: '/integrations', label: 'Integrations', icon: Plug },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function SecureScanBrandMark() {
  return (
    <svg width="30" height="30" viewBox="0 0 32 32" fill="none" aria-hidden="true" className="shrink-0">
      <rect width="32" height="32" rx="8" fill="var(--accent-primary)" />
      <path
        d="M16 6.5L23.5 9.8V15.4C23.5 20.1 20.3 24.1 16 25.6C11.7 24.1 8.5 20.1 8.5 15.4V9.8L16 6.5Z"
        stroke="white"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M16 10.2V21.5M11.6 13.4L20.4 18.2M20.4 13.4L11.6 18.2"
        stroke="#DCEEFF"
        strokeWidth="1.35"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function AppSidebar() {
  const { user, sidebarOpen, setSidebarOpen, sidebarCollapsed, toggleSidebarCollapsed } = useAppStore();

  return (
    <>
      {sidebarOpen && (
        <div
          className="fixed inset-0 bg-black/40 backdrop-blur-[1px] z-30 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      <aside
        className={`fixed lg:sticky top-0 left-0 z-40 h-screen shrink-0 flex flex-col border-r transition-[width,transform] duration-200 ${
          sidebarCollapsed ? 'lg:w-[68px]' : 'lg:w-[244px]'
        } w-[244px] ${sidebarOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}`}
        style={{
          backgroundColor: 'var(--bg-surface)',
          borderColor: 'var(--border-color)',
        }}
      >
        {/* Brand Header */}
        <div
          className="h-14 px-3.5 flex items-center justify-between border-b"
          style={{ borderColor: 'var(--border-color)' }}
        >
          <Link
            to="/"
            onClick={() => setSidebarOpen(false)}
            className="flex items-center gap-2.5 no-underline min-w-0"
            style={{ color: 'var(--text-primary)' }}
          >
            <SecureScanBrandMark />
            {!sidebarCollapsed && (
              <div className="min-w-0">
                <div className="text-[14.5px] font-semibold tracking-tight leading-none truncate">
                  SecureScan
                </div>
                <div
                  className="text-[10px] font-mono uppercase tracking-[0.11em] mt-1 leading-none"
                  style={{ color: 'var(--text-muted)' }}
                >
                  APPSEC PLATFORM
                </div>
              </div>
            )}
          </Link>

          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="lg:hidden p-1 rounded border-0 bg-transparent cursor-pointer"
            style={{ color: 'var(--text-secondary)' }}
            aria-label="Close navigation"
          >
            <AppIcon icon={X} variant="inline" />
          </button>

          <button
            type="button"
            onClick={toggleSidebarCollapsed}
            className="hidden lg:inline-flex items-center justify-center w-6 h-6 rounded-md border-0 bg-transparent cursor-pointer hover:opacity-80"
            style={{ color: 'var(--text-muted)' }}
            title={sidebarCollapsed ? 'Expand navigation' : 'Collapse navigation'}
            aria-label={sidebarCollapsed ? 'Expand navigation' : 'Collapse navigation'}
          >
            <AppIcon icon={sidebarCollapsed ? ChevronRight : ChevronLeft} variant="inline" />
          </button>
        </div>

        {/* Navigation Rail */}
        <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-1" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              title={sidebarCollapsed ? item.label : undefined}
              onClick={() => setSidebarOpen(false)}
              className="group relative flex items-center gap-3 px-3 py-2 rounded-lg text-[13.5px] no-underline transition-colors duration-150"
              style={({ isActive }) => ({
                backgroundColor: isActive ? 'var(--accent-soft)' : 'transparent',
                color: isActive ? 'var(--accent-primary)' : 'var(--text-secondary)',
                fontWeight: isActive ? 600 : 500,
              })}
            >
              {({ isActive }) => (
                <>
                  {isActive && (
                    <span
                      className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-r-full"
                      style={{ backgroundColor: 'var(--accent-primary)' }}
                      aria-hidden="true"
                    />
                  )}
                  <AppIcon
                    icon={item.icon}
                    variant="nav"
                    style={{ color: isActive ? 'var(--accent-primary)' : 'var(--text-secondary)' }}
                  />
                  {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                </>
              )}
            </NavLink>
          ))}
        </nav>

        {/* Bottom User & Org Profile */}
        <div
          className="p-3 border-t"
          style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-secondary)' }}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className="w-8 h-8 rounded-lg flex items-center justify-center text-xs font-semibold shrink-0 border"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border-frost)',
                color: 'var(--accent-primary)',
              }}
            >
              {(user?.full_name || 'U')
                .split(' ')
                .map((p) => p[0])
                .join('')
                .slice(0, 2)
                .toUpperCase()}
            </div>
            {!sidebarCollapsed && (
              <div className="min-w-0 flex-1">
                <div className="text-[12.5px] font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
                  {user?.full_name || 'Operator'}
                </div>
                <div className="text-[11px] truncate" style={{ color: 'var(--text-secondary)' }}>
                  {user?.organization_name || 'Organization'}
                </div>
                <div
                  className="text-[10px] font-mono uppercase tracking-wider mt-0.5"
                  style={{ color: 'var(--text-muted)' }}
                >
                  {user?.role?.replace(/_/g, ' ') || 'User'}
                </div>
              </div>
            )}
          </div>
        </div>
      </aside>
    </>
  );
}
