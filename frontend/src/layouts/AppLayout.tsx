import { Outlet } from 'react-router-dom';
import { AppSidebar } from './AppSidebar';
import { AppHeader } from './AppHeader';
import { ToastRegion } from '../components/ui/Badges';

export function AppLayout() {
  return (
    <div className="min-h-screen flex" style={{ backgroundColor: 'var(--bg-app)', color: 'var(--text-primary)' }}>
      <AppSidebar />
      <div className="flex-1 min-w-0 flex flex-col">
        <AppHeader />
        <main className="flex-1 px-4 py-6 lg:px-8 lg:py-7 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
      <ToastRegion />
    </div>
  );
}
