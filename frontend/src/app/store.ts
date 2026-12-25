import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import type { User } from '../types/api';

export interface ToastItem {
  id: string;
  title: string;
  description?: string;
  variant?: 'info' | 'success' | 'warning' | 'error';
}

interface AppState {
  accessToken: string | null;
  refreshToken: string | null;
  user: User | null;
  theme: 'light' | 'dark';
  selectedProjectId: string;
  sidebarOpen: boolean;
  sidebarCollapsed: boolean;
  toasts: ToastItem[];
  setAuth: (accessToken: string, refreshToken: string, user?: User | null) => void;
  setUser: (user: User | null) => void;
  clearAuth: () => void;
  toggleTheme: () => void;
  setTheme: (theme: 'light' | 'dark') => void;
  setSelectedProjectId: (projectId: string) => void;
  setSidebarOpen: (open: boolean) => void;
  toggleSidebarCollapsed: () => void;
  pushToast: (toast: Omit<ToastItem, 'id'>) => void;
  dismissToast: (id: string) => void;
}

export const useAppStore = create<AppState>()(
  persist(
    (set) => ({
      accessToken: null,
      refreshToken: null,
      user: null,
      theme: 'light',
      selectedProjectId: '',
      sidebarOpen: false,
      sidebarCollapsed: false,
      toasts: [],
      setAuth: (accessToken, refreshToken, user = null) =>
        set((s) => ({ accessToken, refreshToken, user: user ?? s.user })),
      setUser: (user) => set({ user }),
      clearAuth: () => set({ accessToken: null, refreshToken: null, user: null }),
      toggleTheme: () =>
        set((s) => {
          const next = s.theme === 'light' ? 'dark' : 'light';
          if (typeof document !== 'undefined') {
            document.documentElement.classList.toggle('dark', next === 'dark');
          }
          return { theme: next };
        }),
      setTheme: (theme) => {
        if (typeof document !== 'undefined') {
          document.documentElement.classList.toggle('dark', theme === 'dark');
        }
        set({ theme });
      },
      setSelectedProjectId: (selectedProjectId) => set({ selectedProjectId }),
      setSidebarOpen: (sidebarOpen) => set({ sidebarOpen }),
      toggleSidebarCollapsed: () => set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),
      pushToast: (toast) => {
        const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
        set((s) => ({ toasts: [...s.toasts.slice(-3), { ...toast, id }] }));
        if (typeof window !== 'undefined') {
          window.setTimeout(() => {
            set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
          }, 4200);
        }
      },
      dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
    }),
    {
      name: 'securescan-storage',
      partialize: (s) => ({
        accessToken: s.accessToken,
        refreshToken: s.refreshToken,
        user: s.user,
        theme: s.theme,
        selectedProjectId: s.selectedProjectId,
        sidebarCollapsed: s.sidebarCollapsed,
      }),
    },
  ),
);
