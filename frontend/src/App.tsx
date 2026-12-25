import { useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useAppStore } from './app/store';
import { AppLayout } from './layouts/AppLayout';
import { LoginPage } from './features/auth/LoginPage';
import { DashboardPage } from './features/dashboard/DashboardPage';
import { ProjectsPage } from './features/projects/ProjectsPage';
import { ProjectDetailPage } from './features/projects/ProjectDetailPage';
import { NewScanWizardPage } from './features/scans/NewScanWizardPage';
import { ScanHistoryPage } from './features/scans/ScanHistoryPage';
import { ScanDetailPage } from './features/scans/ScanDetailPage';
import { VulnerabilitiesPage } from './features/vulnerabilities/VulnerabilitiesPage';
import { VulnerabilityDetailPage } from './features/vulnerabilities/VulnerabilityDetailPage';
import { ReportsPage } from './features/reports/ReportsPage';
import { RemediationPage } from './features/remediation/RemediationPage';
import { IntegrationsPage } from './features/integrations/IntegrationsPage';
import { SettingsPage } from './features/settings/SettingsPage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 5000,
    },
  },
});

function RequireAuth({ children }: { children: React.ReactNode }) {
  const token = useAppStore((s) => s.accessToken);
  if (!token) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
}

export function App() {
  const theme = useAppStore((s) => s.theme);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
  }, [theme]);

  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route
            element={
              <RequireAuth>
                <AppLayout />
              </RequireAuth>
            }
          >
            <Route path="/" element={<DashboardPage />} />
            <Route path="/projects" element={<ProjectsPage />} />
            <Route path="/projects/:projectId" element={<ProjectDetailPage />} />
            <Route path="/scans/new" element={<NewScanWizardPage />} />
            <Route path="/scans" element={<ScanHistoryPage />} />
            <Route path="/scans/:scanId" element={<ScanDetailPage />} />
            <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
            <Route path="/vulnerabilities/:findingId" element={<VulnerabilityDetailPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/remediation" element={<RemediationPage />} />
            <Route path="/integrations" element={<IntegrationsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  );
}

export default App;
