import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Bell, ChevronDown, FolderKanban, LogOut, Menu, Moon, Search, Sun } from 'lucide-react';
import { useAppStore } from '../app/store';
import { authApi, projectsApi, scansApi } from '../services/api';
import { AppIcon } from '../components/ui/Icon';
import { ScanStatusBadge } from '../components/ui/Badges';

export function AppHeader() {
  const {
    user,
    theme,
    toggleTheme,
    selectedProjectId,
    setSelectedProjectId,
    clearAuth,
    refreshToken,
    setSidebarOpen,
  } = useAppStore();
  const location = useLocation();
  const navigate = useNavigate();
  const [searchQuery, setSearchQuery] = useState('');
  const [notifOpen, setNotifOpen] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const { data: projectsData } = useQuery({
    queryKey: ['projects-selector'],
    queryFn: () => projectsApi.list({ page_size: 50 }),
  });

  const { data: recentScans } = useQuery({
    queryKey: ['header-recent-scans'],
    queryFn: () => scansApi.list({ page_size: 5 }),
    refetchInterval: 15000,
  });

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const breadcrumbs = location.pathname
    .split('/')
    .filter(Boolean)
    .map((seg) => seg.replace(/-/g, ' '));

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (searchQuery.trim()) {
      navigate(`/vulnerabilities?search=${encodeURIComponent(searchQuery.trim())}`);
    }
  };

  const handleLogout = async () => {
    if (refreshToken) {
      try {
        await authApi.logout(refreshToken);
      } catch {
        // ignore network errors during sign out
      }
    }
    clearAuth();
    navigate('/login');
  };

  const activeRunningCount =
    recentScans?.items.filter((s) => !['completed', 'failed', 'cancelled', 'created'].includes(s.status)).length ?? 0;

  return (
    <header
      className="sticky top-0 z-20 h-14 px-4 lg:px-6 border-b flex items-center justify-between gap-3 backdrop-blur-md"
      style={{
        backgroundColor: 'var(--bg-glass)',
        borderColor: 'var(--border-color)',
      }}
    >
      {/* Left: Mobile Menu + Breadcrumbs */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          className="lg:hidden p-1.5 rounded-md border bg-transparent cursor-pointer"
          style={{ borderColor: 'var(--border-color)', color: 'var(--text-primary)' }}
          onClick={() => setSidebarOpen(true)}
          aria-label="Open menu"
        >
          <AppIcon icon={Menu} variant="inline" />
        </button>

        <nav className="hidden sm:flex items-center gap-1.5 text-[12.5px] min-w-0" aria-label="Breadcrumb">
          <Link to="/" className="no-underline hover:underline font-medium" style={{ color: 'var(--text-secondary)' }}>
            SecureScan
          </Link>
          {breadcrumbs.length === 0 ? (
            <>
              <span style={{ color: 'var(--text-muted)' }}>/</span>
              <span className="font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
                Overview
              </span>
            </>
          ) : (
            breadcrumbs.map((b, i) => (
              <span key={i} className="flex items-center gap-1.5 min-w-0">
                <span style={{ color: 'var(--text-muted)' }}>/</span>
                <span
                  className="capitalize truncate"
                  style={{
                    color: i === breadcrumbs.length - 1 ? 'var(--text-primary)' : 'var(--text-secondary)',
                    fontWeight: i === breadcrumbs.length - 1 ? 600 : 500,
                  }}
                >
                  {b}
                </span>
              </span>
            ))
          )}
        </nav>
      </div>

      {/* Right Controls */}
      <div className="flex items-center gap-2.5">
        {/* Project Selector */}
        <div
          className="hidden sm:flex items-center gap-1.5 h-8 px-2.5 rounded-lg border"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'var(--border-color)',
          }}
        >
          <AppIcon icon={FolderKanban} variant="inline" style={{ color: 'var(--text-muted)' }} />
          <select
            aria-label="Current project filter"
            value={selectedProjectId}
            onChange={(e) => setSelectedProjectId(e.target.value)}
            className="bg-transparent border-0 text-[12.5px] font-medium outline-none cursor-pointer max-w-[165px]"
            style={{ color: 'var(--text-primary)' }}
          >
            <option value="">All Projects</option>
            {projectsData?.items.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>

        {/* Global Vulnerability Search with subtle Frost edge */}
        <form onSubmit={handleSearch} className="hidden md:flex items-center relative">
          <AppIcon
            icon={Search}
            variant="inline"
            className="absolute left-2.5 pointer-events-none"
            style={{ color: 'var(--text-muted)' }}
          />
          <input
            ref={searchInputRef}
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search findings, CVEs, URLs..."
            aria-label="Global vulnerability search"
            className="h-8 pl-8 pr-8 rounded-lg text-[12.5px] w-56 lg:w-64 outline-none transition-all fl-frost-surface"
            style={{ color: 'var(--text-primary)' }}
          />
          <kbd
            className="absolute right-2 text-[10px] font-mono px-1.5 py-0.5 rounded border pointer-events-none"
            style={{
              backgroundColor: 'var(--bg-secondary)',
              borderColor: 'var(--border-color)',
              color: 'var(--text-muted)',
            }}
          >
            /
          </kbd>
        </form>

        <div className="hidden md:block h-5 w-px mx-0.5" style={{ backgroundColor: 'var(--border-color)' }} />

        {/* Notification Control */}
        <div className="relative">
          <button
            type="button"
            onClick={() => {
              setNotifOpen((v) => !v);
              setAccountOpen(false);
            }}
            className="relative h-8 w-8 rounded-lg flex items-center justify-center border-0 bg-transparent cursor-pointer transition-colors"
            style={{ color: 'var(--text-secondary)' }}
            aria-label="Notifications"
          >
            <AppIcon icon={Bell} variant="inline" />
            {activeRunningCount > 0 && (
              <span
                className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full"
                style={{ backgroundColor: 'var(--accent-primary)' }}
              />
            )}
          </button>

          {notifOpen && (
            <div
              className="absolute right-0 mt-2 w-80 ss-card shadow-xl p-3.5 z-50"
              style={{ backgroundColor: 'var(--bg-elevated)' }}
            >
              <div className="flex items-center justify-between mb-2.5">
                <span className="text-[13px] font-semibold">Assessment Activity</span>
                <Link
                  to="/scans"
                  onClick={() => setNotifOpen(false)}
                  className="text-[11.5px] no-underline font-medium"
                  style={{ color: 'var(--accent-primary)' }}
                >
                  View all
                </Link>
              </div>
              {recentScans?.items.length ? (
                <div className="space-y-2">
                  {recentScans.items.map((s) => (
                    <Link
                      key={s.id}
                      to={`/scans/${s.id}`}
                      onClick={() => setNotifOpen(false)}
                      className="block p-2.5 rounded-lg border text-xs no-underline transition-colors fl-table-row"
                      style={{ borderColor: 'var(--border-color)', color: 'var(--text-primary)' }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold truncate">{s.name}</span>
                        <ScanStatusBadge status={s.status} />
                      </div>
                      <div className="text-[11px] font-mono mt-1 truncate" style={{ color: 'var(--text-secondary)' }}>
                        {s.target_url} • {s.progress_percent}%
                      </div>
                    </Link>
                  ))}
                </div>
              ) : (
                <div className="text-xs py-4 text-center" style={{ color: 'var(--text-muted)' }}>
                  No recent scan notifications.
                </div>
              )}
            </div>
          )}
        </div>

        {/* Theme Switch */}
        <button
          type="button"
          onClick={toggleTheme}
          className="h-8 w-8 rounded-lg flex items-center justify-center border-0 bg-transparent cursor-pointer transition-colors"
          style={{ color: 'var(--text-secondary)' }}
          aria-label="Toggle theme"
          title={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
        >
          <AppIcon icon={theme === 'light' ? Moon : Sun} variant="inline" />
        </button>

        {/* User Account Menu */}
        <div className="relative">
          <button
            type="button"
            onClick={() => {
              setAccountOpen((v) => !v);
              setNotifOpen(false);
            }}
            className="h-8 pl-2 pr-1.5 rounded-lg flex items-center gap-2 border-0 bg-transparent cursor-pointer"
            style={{ color: 'var(--text-primary)' }}
            aria-label="Account menu"
          >
            <span
              className="w-6 h-6 rounded-md flex items-center justify-center text-[11px] font-semibold"
              style={{
                backgroundColor: 'var(--accent-soft)',
                color: 'var(--accent-primary)',
              }}
            >
              {(user?.full_name || 'U').charAt(0).toUpperCase()}
            </span>
            <span className="hidden lg:inline text-[12.5px] font-medium max-w-[120px] truncate">
              {user?.full_name || 'Account'}
            </span>
            <AppIcon icon={ChevronDown} variant="inline" style={{ color: 'var(--text-muted)' }} />
          </button>

          {accountOpen && (
            <div
              className="absolute right-0 mt-2 w-56 ss-card shadow-xl p-2 z-50"
              style={{ backgroundColor: 'var(--bg-elevated)' }}
            >
              <div className="px-2.5 py-2 border-b mb-1" style={{ borderColor: 'var(--border-color)' }}>
                <div className="text-[12.5px] font-semibold truncate">{user?.full_name}</div>
                <div className="text-[11px] truncate" style={{ color: 'var(--text-secondary)' }}>
                  {user?.email}
                </div>
              </div>
              <Link
                to="/settings"
                onClick={() => setAccountOpen(false)}
                className="block px-2.5 py-1.5 rounded-md text-[12.5px] no-underline fl-table-row"
                style={{ color: 'var(--text-primary)' }}
              >
                Settings & RBAC
              </Link>
              <button
                type="button"
                onClick={handleLogout}
                className="w-full text-left px-2.5 py-1.5 rounded-md text-[12.5px] border-0 bg-transparent cursor-pointer flex items-center gap-2 fl-table-row"
                style={{ color: 'var(--sev-critical)' }}
              >
                <AppIcon icon={LogOut} variant="inline" />
                Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
