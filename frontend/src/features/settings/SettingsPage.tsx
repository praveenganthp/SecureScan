import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Settings, Shield, UserPlus } from 'lucide-react';
import { integrationsApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { StatusIndicator } from '../../components/ui/Badges';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';
import type { UserRole } from '../../types/api';

export function SettingsPage() {
  const qc = useQueryClient();
  const { user, setUser, theme, setTheme, pushToast } = useAppStore();
  const [timezone, setTimezone] = useState(user?.timezone || 'UTC');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<UserRole>('developer');
  const [errMsg, setErrMsg] = useState('');
  const [retentionDays, setRetentionDays] = useState<number>(365);
  const [alertEmail, setAlertEmail] = useState('');
  const [alertWebhook, setAlertWebhook] = useState('');

  const { data: orgSettings } = useQuery({
    queryKey: ['org-settings'],
    queryFn: async () => {
      const s = await integrationsApi.getOrgSettings();
      setRetentionDays(s.data_retention_days);
      setAlertEmail(s.critical_alert_email || '');
      setAlertWebhook(s.critical_alert_webhook_url || '');
      return s;
    },
  });

  const saveOrgMut = useMutation({
    mutationFn: () =>
      integrationsApi.updateOrgSettings({
        data_retention_days: retentionDays,
        critical_alert_email: alertEmail || null,
        critical_alert_webhook_url: alertWebhook || null,
      }),
    onSuccess: () => {
      pushToast({ title: 'Organization retention & alert settings saved', variant: 'success' });
      qc.invalidateQueries({ queryKey: ['org-settings'] });
    },
  });

  const pruneMut = useMutation({
    mutationFn: () => integrationsApi.pruneRetention(),
    onSuccess: (res) => {
      pushToast({ title: `Pruned ${res.scans_pruned} expired scan(s)`, variant: 'info' });
    },
  });

  const { data: users } = useQuery({
    queryKey: ['settings-users'],
    queryFn: () => integrationsApi.listUsers(),
  });

  const { data: auditLogs } = useQuery({
    queryKey: ['settings-audit'],
    queryFn: () => integrationsApi.auditLogs(),
    enabled: user?.role !== 'developer',
  });

  const tzMut = useMutation({
    mutationFn: () => integrationsApi.updateMyTimezone(timezone),
    onSuccess: (updated) => {
      setUser(updated);
      pushToast({ title: 'Preferences saved', description: `Timezone set to ${updated.timezone}`, variant: 'success' });
    },
  });

  const addUserMut = useMutation({
    mutationFn: () => integrationsApi.createUser({ email, full_name: fullName, password, role }),
    onSuccess: () => {
      setEmail('');
      setFullName('');
      setPassword('');
      setErrMsg('');
      pushToast({ title: 'User added', variant: 'success' });
      qc.invalidateQueries({ queryKey: ['settings-users'] });
    },
    onError: (err: any) => setErrMsg(err?.response?.data?.detail || 'Failed to add user'),
  });

  const canManageUsers = user?.role === 'super_admin' || user?.role === 'org_admin';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings & Access Control"
        subtitle="Manage Frostline appearance, display timezone, organization RBAC roles, and immutable audit logs."
      />

      {/* Preferences */}
      <section className="ss-card p-5 flex flex-wrap items-end gap-4">
        <div>
          <label className="fl-label block mb-1.5">Interface Theme</label>
          <select
            value={theme}
            onChange={(e) => setTheme(e.target.value as 'light' | 'dark')}
            className="ss-input w-48"
            aria-label="Interface theme"
          >
            <option value="light">Frostline Light</option>
            <option value="dark">Midnight Winter Dark</option>
          </select>
        </div>

        <div>
          <label className="fl-label block mb-1.5">Display Timezone (Stored in UTC)</label>
          <select value={timezone} onChange={(e) => setTimezone(e.target.value)} className="ss-input w-56">
            <option value="UTC">UTC</option>
            <option value="America/New_York">America/New_York</option>
            <option value="Europe/London">Europe/London</option>
            <option value="Asia/Kolkata">Asia/Kolkata</option>
            <option value="Asia/Tokyo">Asia/Tokyo</option>
          </select>
        </div>

        <button onClick={() => tzMut.mutate()} disabled={tzMut.isPending} className="ss-btn-secondary">
          <AppIcon icon={Settings} variant="inline" />
          Save Preferences
        </button>
      </section>

      {/* User Management */}
      <section className="ss-card p-5 space-y-4">
        <h2 className="fl-card-title flex items-center gap-2">
          <AppIcon icon={Shield} variant="inline" style={{ color: 'var(--accent-primary)' }} />
          Organization Users & RBAC Roles
        </h2>

        {canManageUsers && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              addUserMut.mutate();
            }}
            className="grid grid-cols-1 sm:grid-cols-5 gap-3 items-end pb-4 border-b"
            style={{ borderColor: 'var(--border-color)' }}
          >
            <div>
              <label className="fl-label block mb-1.5">Full Name</label>
              <input required value={fullName} onChange={(e) => setFullName(e.target.value)} className="ss-input" />
            </div>
            <div>
              <label className="fl-label block mb-1.5">Email</label>
              <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className="ss-input" />
            </div>
            <div>
              <label className="fl-label block mb-1.5">Password (min 10)</label>
              <input type="password" required minLength={10} value={password} onChange={(e) => setPassword(e.target.value)} className="ss-input" />
            </div>
            <div>
              <label className="fl-label block mb-1.5">Role</label>
              <select value={role} onChange={(e) => setRole(e.target.value as UserRole)} className="ss-input">
                <option value="org_admin">Organization Admin</option>
                <option value="security_engineer">Security Engineer</option>
                <option value="developer">Developer</option>
                <option value="auditor">Read-only Auditor</option>
              </select>
            </div>
            <button type="submit" disabled={addUserMut.isPending} className="ss-btn-primary justify-center">
              <AppIcon icon={UserPlus} variant="inline" />
              Add User
            </button>
          </form>
        )}

        {errMsg && <div className="text-xs" style={{ color: 'var(--sev-critical)' }}>{errMsg}</div>}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr className="border-b text-[11.5px] uppercase tracking-wider" style={{ borderColor: 'var(--border-color)', color: 'var(--text-muted)' }}>
                <th className="py-2.5 px-3 font-medium">Name</th>
                <th className="py-2.5 px-3 font-medium">Email</th>
                <th className="py-2.5 px-3 font-medium">Role</th>
                <th className="py-2.5 px-3 font-medium">Status</th>
              </tr>
            </thead>
            <tbody>
              {users?.map((u) => (
                <tr key={u.id} className="border-b last:border-b-0 fl-table-row" style={{ borderColor: 'var(--border-color)' }}>
                  <td className="py-3 px-3 font-semibold">{u.full_name}</td>
                  <td className="py-3 px-3 font-mono text-xs">{u.email}</td>
                  <td className="py-3 px-3 uppercase font-mono text-xs">{u.role}</td>
                  <td className="py-3 px-3">
                    <StatusIndicator label={u.is_active ? 'Active' : 'Disabled'} tone={u.is_active ? 'success' : 'neutral'} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Audit Logs */}
      {auditLogs && (
        <section className="ss-card p-5 space-y-3">
          <h2 className="fl-card-title">Security Audit Trail</h2>
          <div className="max-h-64 overflow-y-auto space-y-1.5 text-xs font-mono">
            {auditLogs.map((log: any) => (
              <div key={log.id} className="p-2.5 rounded-lg border" style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-secondary)' }}>
                <span style={{ color: 'var(--text-muted)' }}>{new Date(log.created_at).toLocaleString()}</span> •{' '}
                <strong>{log.action}</strong> ({log.resource_type})
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Organization Data Retention & Critical Alerts */}
      {orgSettings && (
        <section className="ss-card p-5 space-y-4">
          <h2 className="fl-card-title">Data Retention & Critical Finding Notifications</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="fl-label block mb-1.5">Retention Window (Days)</label>
              <input
                type="number"
                min={7}
                max={3650}
                value={retentionDays}
                onChange={(e) => setRetentionDays(Number(e.target.value))}
                disabled={!canManageUsers}
                className="ss-input"
              />
            </div>
            <div>
              <label className="fl-label block mb-1.5">Critical Finding Alert Email</label>
              <input
                type="email"
                value={alertEmail}
                onChange={(e) => setAlertEmail(e.target.value)}
                disabled={!canManageUsers}
                placeholder="secops@example.com"
                className="ss-input"
              />
            </div>
            <div>
              <label className="fl-label block mb-1.5">Critical Finding Webhook URL</label>
              <input
                value={alertWebhook}
                onChange={(e) => setAlertWebhook(e.target.value)}
                disabled={!canManageUsers}
                placeholder="https://hooks.example.com/securescan"
                className="ss-input font-mono"
              />
            </div>
          </div>
          {canManageUsers && (
            <div className="flex flex-wrap gap-2.5">
              <button onClick={() => saveOrgMut.mutate()} disabled={saveOrgMut.isPending} className="ss-btn-primary">
                Save Policy & Alert Settings
              </button>
              <button onClick={() => pruneMut.mutate()} disabled={pruneMut.isPending} className="ss-btn-secondary">
                Run Retention Prune Now
              </button>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
