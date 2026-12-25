import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Lock } from 'lucide-react';
import { authApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { SecureScanBrandMark } from '../../layouts/AppSidebar';
import { FrostedComposer } from '../../components/ui/FrostedComposer';
import { AppIcon } from '../../components/ui/Icon';

export function LoginPage() {
  const navigate = useNavigate();
  const { setAuth, setUser } = useAppStore();
  const [initialized, setInitialized] = useState<boolean | null>(null);
  const [orgName, setOrgName] = useState('');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    authApi
      .bootstrapStatus()
      .then((res) => setInitialized(res.initialized))
      .catch(() => setInitialized(true));
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      if (initialized === false) {
        await authApi.setup({
          organization_name: orgName,
          full_name: fullName,
          email,
          password,
        });
      }
      const tokens = await authApi.login({ email, password });
      setAuth(tokens.access_token, tokens.refresh_token);
      const me = await authApi.me();
      setUser(me);
      navigate('/');
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Authentication failed. Check your credentials.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="min-h-screen flex flex-col items-center justify-center p-4"
      style={{ backgroundColor: 'var(--bg-app)', color: 'var(--text-primary)' }}
    >
      <div className="w-full max-w-[420px]">
        <FrostedComposer subtle className="p-7 sm:p-8">
          <div className="flex items-center gap-3 mb-6">
            <SecureScanBrandMark />
            <div>
              <h1 className="text-[20px] font-semibold tracking-tight m-0 leading-tight">SecureScan</h1>
              <p className="text-[12.5px] m-0 mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                {initialized === false
                  ? 'Initial Organization & Administrator Setup'
                  : 'Frostline AppSec Command Center'}
              </p>
            </div>
          </div>

          {error && (
            <div
              className="mb-4 p-3 rounded-lg text-[12.5px] border"
              style={{
                backgroundColor: 'var(--sev-critical-bg)',
                color: 'var(--sev-critical)',
                borderColor: 'var(--sev-critical-border)',
              }}
            >
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {initialized === false && (
              <>
                <div>
                  <label className="fl-label block mb-1.5">Organization Name</label>
                  <input
                    required
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="Acme Security Engineering"
                    className="ss-input"
                  />
                </div>
                <div>
                  <label className="fl-label block mb-1.5">Administrator Full Name</label>
                  <input
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="ss-input"
                  />
                </div>
              </>
            )}

            <div>
              <label className="fl-label block mb-1.5">Work Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="security@company.com"
                className="ss-input"
              />
            </div>

            <div>
              <label className="fl-label block mb-1.5">Password</label>
              <input
                type="password"
                required
                minLength={initialized === false ? 10 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={initialized === false ? 'Minimum 10 characters' : 'Enter password'}
                className="ss-input"
              />
            </div>

            <button
              type="submit"
              disabled={loading || initialized === null}
              className="ss-btn-primary w-full justify-center py-2.5 mt-2"
            >
              <AppIcon icon={Lock} variant="inline" />
              {loading
                ? 'Authenticating...'
                : initialized === false
                  ? 'Initialize Organization & Sign In'
                  : 'Sign In to SecureScan'}
            </button>
          </form>
        </FrostedComposer>

        <p className="text-center text-[11.5px] mt-4" style={{ color: 'var(--text-muted)' }}>
          Authorized application security assessment platform • Encrypted session controls
        </p>
      </div>
    </div>
  );
}
