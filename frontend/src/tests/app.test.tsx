import { act, fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom/vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { describe, expect, it, vi } from 'vitest';
import { SeverityBadge, ScanStatusBadge, ValidationStatusBadge } from '../components/ui/Badges';
import { FrostedComposer } from '../components/ui/FrostedComposer';
import { NewScanWizardPage } from '../features/scans/NewScanWizardPage';
import { LoginPage } from '../features/auth/LoginPage';
import { DashboardPage } from '../features/dashboard/DashboardPage';

vi.mock('../services/api', () => ({
  authApi: {
    bootstrapStatus: vi.fn().mockResolvedValue({ initialized: true }),
    login: vi.fn(),
    setup: vi.fn(),
    me: vi.fn(),
  },
  projectsApi: {
    list: vi.fn().mockResolvedValue({
      items: [
        {
          id: 'proj-1',
          name: 'Demo Portal',
          environment: 'staging',
          target_domains: ['staging.example.com'],
        },
      ],
      total: 1,
      page: 1,
      page_size: 100,
    }),
  },
  scansApi: {
    validateTarget: vi.fn(),
    create: vi.fn(),
  },
  dashboardApi: {
    summary: vi.fn().mockResolvedValue({
      total_projects: 1,
      total_completed_scans: 1,
      running_scans: 0,
      total_discovered_urls: 12,
      total_discovered_endpoints: 3,
      severity_counts: { critical: 0, high: 2, medium: 3, low: 2, informational: 1 },
      confirmed_findings: 6,
      potential_findings: 2,
      open_vulnerabilities: 8,
      fixed_vulnerabilities: 0,
      average_risk_score: 68.5,
      vulnerabilities_by_severity: [
        { severity: 'Critical', key: 'critical', count: 0 },
        { severity: 'High', key: 'high', count: 2 },
        { severity: 'Medium', key: 'medium', count: 3 },
        { severity: 'Low', key: 'low', count: 2 },
        { severity: 'Informational', key: 'informational', count: 1 },
      ],
      vulnerability_trends: [{ date: '2026-12-12', critical: 0, high: 2, medium: 3, low: 2, total: 8 }],
      findings_by_owasp: [{ category: 'A05:2021 - Security Misconfiguration', count: 5 }],
      scan_activity: [{ date: '2026-12-12', completed: 1, failed: 0, total: 1 }],
      top_affected_projects: [],
      recent_scans: [],
    }),
  },
  findingsApi: {
    list: vi.fn().mockResolvedValue({ items: [], total: 0, page: 1, page_size: 5 }),
  },
}));

describe('Frostline Design System Components', () => {
  it('renders severity, validation, scan status badges and FrostedComposer', () => {
    render(
      <FrostedComposer>
        <SeverityBadge severity="critical" />
        <ValidationStatusBadge status="confirmed" />
        <ScanStatusBadge status="completed" />
      </FrostedComposer>,
    );
    expect(screen.getByText('Critical')).toBeInTheDocument();
    expect(screen.getByText('Confirmed')).toBeInTheDocument();
    expect(screen.getByText('completed')).toBeInTheDocument();
  });
});

describe('LoginPage', () => {
  it('renders Frostline sign-in form when platform is initialized', async () => {
    render(
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>,
    );
    expect(await screen.findByText('Sign In to SecureScan')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('security@company.com')).toBeInTheDocument();
  });
});

describe('DashboardPage', () => {
  it('shows honest empty state for trend chart when fewer than 2 historical scans exist', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DashboardPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText('Security Overview')).toBeInTheDocument();
    expect(
      await screen.findByText(
        'Not enough historical scan data to display a trend. Complete additional scans to unlock this insight.',
      ),
    ).toBeInTheDocument();
  });
});

describe('NewScanWizardPage', () => {
  it('renders Frosted Target Composer and enforces authorization confirmation', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <NewScanWizardPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(screen.getByText('Start a Security Assessment')).toBeInTheDocument();
    expect(screen.getByLabelText('Target Application URL')).toBeInTheDocument();
    expect(screen.getByText('Step 1: Assessment Metadata & Project')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByText('Review & Authorize'));
    });
    expect(await screen.findByText('Step 5: Review & Explicit Authorization')).toBeInTheDocument();

    const startBtn = screen.getByRole('button', { name: /Start Authorized Scan/i });
    expect(startBtn).toBeDisabled();
  });
});
