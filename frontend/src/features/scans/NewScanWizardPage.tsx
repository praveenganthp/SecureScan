import { useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Globe,
  Lock,
  Play,
  Radar,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import { projectsApi, scansApi } from '../../services/api';
import { useAppStore } from '../../app/store';
import { FrostedComposer } from '../../components/ui/FrostedComposer';
import { PageHeader } from '../../components/ui/Cards';
import { AppIcon } from '../../components/ui/Icon';
import type { ScanProfile, TargetValidationResult } from '../../types/api';

const wizardSchema = z.object({
  name: z.string().min(2, 'Scan name is required'),
  project_id: z.string().min(1, 'Select a project'),
  target_url: z.string().url('Enter a valid http:// or https:// URL'),
  environment: z.enum(['development', 'staging', 'production']),
  description: z.string().optional(),

  auth_method: z.enum(['none', 'form', 'cookie', 'bearer', 'headers', 'api', 'assisted']),
  login_url: z.string().optional(),
  username: z.string().optional(),
  password: z.string().optional(),
  username_selector: z.string().optional(),
  password_selector: z.string().optional(),
  submit_selector: z.string().optional(),
  success_indicator: z.string().optional(),
  logged_out_indicator: z.string().optional(),
  post_login_url: z.string().optional(),
  cookie_header: z.string().optional(),
  bearer_token: z.string().optional(),
  custom_headers_json: z.string().optional(),
  assisted_storage_state_json: z.string().optional(),

  approved_domains_csv: z.string().optional(),
  include_patterns_text: z.string().optional(),
  exclude_patterns_text: z.string().optional(),
  approved_api_paths_text: z.string().optional(),
  openapi_spec_url: z.string().optional(),
  openapi_spec_content: z.string().optional(),
  max_crawl_depth: z.number().min(1).max(10),
  max_pages: z.number().min(1).max(2000),
  max_requests_per_second: z.number().min(0.5).max(25),
  scan_duration_limit_seconds: z.number().min(60).max(14400),

  scan_profile: z.enum(['passive', 'baseline', 'standard', 'comprehensive', 'api', 'custom']),
  allow_active_scanning: z.boolean(),
  production_safeguard_confirmed: z.boolean(),
  authorization_confirmed: z.boolean(),
});

type WizardValues = z.infer<typeof wizardSchema>;

const PROFILE_META: Record<ScanProfile, { title: string; impact: string; safety: string; coverage: string }> = {
  passive: {
    title: 'Passive Scan',
    impact: 'Read-only observation. Zero active payloads sent.',
    safety: 'Safest profile — safe for sensitive environments.',
    coverage: 'Browser discovery, headers, cookies, TLS, passive ZAP analysis.',
  },
  baseline: {
    title: 'Baseline Scan',
    impact: 'Low-impact automated checks and full route discovery.',
    safety: 'Non-destructive checks only; rate-limited.',
    coverage: 'Playwright crawl + passive checks + safe reflection & API checks.',
  },
  standard: {
    title: 'Standard Assessment',
    impact: 'Broader DAST + API testing within approved scope.',
    safety: 'Excludes destructive/DoS/brute-force operations.',
    coverage: 'Authenticated crawl, API security checks, ZAP passive & active rules.',
  },
  comprehensive: {
    title: 'Comprehensive Assessment',
    impact: 'Deepest authorized coverage with explicit approval.',
    safety: 'Requires active testing approval and strict scope bounds.',
    coverage: 'Full Spider/AJAX discovery, API checks, expanded ZAP active policy.',
  },
  api: {
    title: 'API Security Assessment',
    impact: 'Focused on REST/OpenAPI endpoints and auth boundaries.',
    safety: 'Safe non-destructive API probing.',
    coverage: 'OpenAPI import, XHR endpoints, auth/CORS/method/error disclosure checks.',
  },
  custom: {
    title: 'Custom Assessment',
    impact: 'Configured directly by operator crawl/rate/active settings.',
    safety: 'Subject to platform SSRF and destructive route exclusions.',
    coverage: 'Tailored mix of browser crawl, API checks, and ZAP.',
  },
};

const PREDEFINED_EXCLUSIONS = [
  { label: 'Logout routes (*/logout*, */signout*)', value: '*/logout*' },
  { label: 'Account deletion (*/account/delete*)', value: '*/account/delete*' },
  { label: 'Payment & checkout (*/payment*, */checkout*)', value: '*/payment*' },
  { label: 'Destructive admin actions (*/admin/reset*, */admin/drop*)', value: '*/admin/reset*' },
];

export function NewScanWizardPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { selectedProjectId, pushToast } = useAppStore();

  const [step, setStep] = useState(1);
  const [validationRes, setValidationRes] = useState<TargetValidationResult | null>(null);
  const [validating, setValidating] = useState(false);
  const [submitError, setSubmitError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [selectedPredefined, setSelectedPredefined] = useState<string[]>([
    '*/logout*',
    '*/account/delete*',
    '*/payment*',
    '*/admin/reset*',
  ]);

  const { data: projectsData } = useQuery({
    queryKey: ['projects-wizard'],
    queryFn: () => projectsApi.list({ page_size: 100 }),
  });

  const form = useForm<WizardValues>({
    resolver: zodResolver(wizardSchema),
    defaultValues: {
      name: '',
      project_id: searchParams.get('projectId') || selectedProjectId || '',
      target_url: '',
      environment: 'staging',
      description: '',
      auth_method: 'none',
      max_crawl_depth: 3,
      max_pages: 100,
      max_requests_per_second: 5,
      scan_duration_limit_seconds: 1800,
      scan_profile: 'baseline',
      allow_active_scanning: false,
      production_safeguard_confirmed: false,
      authorization_confirmed: false,
    },
  });

  const values = form.watch();

  const runTargetValidation = async () => {
    setValidating(true);
    setValidationRes(null);
    try {
      const res = await scansApi.validateTarget({
        project_id: values.project_id || undefined,
        target_url: values.target_url,
        environment: values.environment,
      });
      setValidationRes(res);
      if (res.valid && res.hostname && !values.approved_domains_csv) {
        form.setValue('approved_domains_csv', res.hostname);
      }
      if (res.valid) {
        pushToast({ title: 'Target validated', description: `Resolved ${res.resolved_ips.join(', ')}`, variant: 'success' });
      }
    } catch (err: any) {
      setValidationRes({
        valid: false,
        resolved_ips: [],
        is_local_target: false,
        errors: [err?.response?.data?.detail || 'Target validation failed'],
        warnings: [],
      });
    } finally {
      setValidating(false);
    }
  };

  const togglePredefined = (val: string) => {
    setSelectedPredefined((prev) => (prev.includes(val) ? prev.filter((x) => x !== val) : [...prev, val]));
  };

  const onSubmit = async (data: WizardValues) => {
    setSubmitError('');
    if (!data.authorization_confirmed) {
      setSubmitError('You must confirm explicit authorization for this target.');
      return;
    }
    if (data.environment === 'production' && !data.production_safeguard_confirmed) {
      setSubmitError('Production environment requires explicit safeguard confirmation.');
      return;
    }

    let customHeaders: Record<string, string> | undefined;
    if (data.custom_headers_json?.trim()) {
      try {
        customHeaders = JSON.parse(data.custom_headers_json);
      } catch {
        setSubmitError('Custom HTTP headers must be valid JSON.');
        return;
      }
    }

    let assistedState: Record<string, unknown> | undefined;
    if (data.assisted_storage_state_json?.trim()) {
      try {
        assistedState = JSON.parse(data.assisted_storage_state_json);
      } catch {
        setSubmitError('Assisted storage state must be valid Playwright storageState JSON.');
        return;
      }
    }

    const customExclusions = (data.exclude_patterns_text || '')
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);

    setSubmitting(true);
    try {
      const scan = await scansApi.create({
        project_id: data.project_id,
        name: data.name,
        description: data.description,
        target_url: data.target_url,
        environment: data.environment,
        scan_profile: data.scan_profile,
        approved_domains: (data.approved_domains_csv || '')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        include_patterns: (data.include_patterns_text || '')
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
        exclude_patterns: Array.from(new Set([...selectedPredefined, ...customExclusions])),
        approved_api_paths: (data.approved_api_paths_text || '')
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
        openapi_spec_url: data.openapi_spec_url || null,
        openapi_spec_content: data.openapi_spec_content || null,
        max_crawl_depth: data.max_crawl_depth,
        max_pages: data.max_pages,
        max_requests_per_second: data.max_requests_per_second,
        scan_duration_limit_seconds: data.scan_duration_limit_seconds,
        allow_active_scanning: data.allow_active_scanning,
        production_safeguard_confirmed: data.production_safeguard_confirmed,
        authorization_confirmed: data.authorization_confirmed,
        inline_auth:
          data.auth_method === 'none'
            ? null
            : {
                auth_method: data.auth_method,
                login_url: data.login_url,
                username: data.username,
                password: data.password,
                username_selector: data.username_selector,
                password_selector: data.password_selector,
                submit_selector: data.submit_selector,
                success_indicator: data.success_indicator,
                logged_out_indicator: data.logged_out_indicator,
                post_login_url: data.post_login_url,
                cookie_header: data.cookie_header,
                bearer_token: data.bearer_token,
                custom_headers: customHeaders,
                assisted_storage_state: assistedState,
              },
        auto_start: true,
      });
      pushToast({ title: 'Scan launched', description: `Running assessment on ${data.target_url}`, variant: 'success' });
      navigate(`/scans/${scan.id}`);
    } catch (err: any) {
      setSubmitError(err?.response?.data?.detail || 'Failed to launch scan.');
    } finally {
      setSubmitting(false);
    }
  };

  const steps = [
    { num: 1, label: 'Target', icon: Globe },
    { num: 2, label: 'Authentication', icon: Lock },
    { num: 3, label: 'Scope', icon: SlidersHorizontal },
    { num: 4, label: 'Scan Profile', icon: Radar },
    { num: 5, label: 'Review & Authorize', icon: ShieldCheck },
  ];

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <PageHeader
        title="Start a Security Assessment"
        subtitle="Configure an authorized security assessment for your application."
      />

      {/* Signature Frosted Composer — Target URL Command Surface */}
      <FrostedComposer className="p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2 text-[12.5px] font-medium" style={{ color: 'var(--text-secondary)' }}>
            <AppIcon icon={Globe} variant="inline" style={{ color: 'var(--accent-primary)' }} />
            <span>Target Application Composer</span>
          </div>
          <div className="flex items-center gap-2">
            <span
              className="text-[11px] font-mono uppercase px-2 py-0.5 rounded border"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border-frost)',
                color: values.environment === 'production' ? 'var(--sev-critical)' : 'var(--accent-primary)',
              }}
            >
              {values.environment}
            </span>
            {validationRes?.valid && (
              <span
                className="inline-flex items-center gap-1 text-[11.5px] font-medium"
                style={{ color: 'var(--status-success)' }}
              >
                <AppIcon icon={CheckCircle2} variant="inline" />
                Verified Target
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-col sm:flex-row gap-2.5 items-stretch sm:items-center">
          <div
            className="flex-1 flex items-center gap-2.5 px-3.5 h-12 rounded-lg border transition-all"
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: form.formState.errors.target_url ? 'var(--sev-critical)' : 'var(--border-strong)',
            }}
          >
            <AppIcon icon={Globe} variant="action" style={{ color: 'var(--accent-primary)' }} />
            <input
              {...form.register('target_url')}
              aria-label="Target Application URL"
              placeholder="https://staging.example.com"
              className="w-full bg-transparent border-0 outline-none font-mono text-[14.5px]"
              style={{ color: 'var(--text-primary)' }}
            />
          </div>

          <select
            aria-label="Target environment"
            {...form.register('environment')}
            className="h-12 px-3 rounded-lg border text-[13px] font-medium outline-none cursor-pointer sm:w-40"
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-primary)',
            }}
          >
            <option value="development">Development</option>
            <option value="staging">Staging</option>
            <option value="production">Production</option>
          </select>

          <button
            type="button"
            onClick={runTargetValidation}
            disabled={validating || !values.target_url}
            className="ss-btn-secondary h-12 px-4 justify-center shrink-0"
          >
            {validating ? 'Validating...' : 'Validate Target'}
          </button>
        </div>

        {form.formState.errors.target_url && (
          <p className="text-[12px] mt-2 mb-0" style={{ color: 'var(--sev-critical)' }}>
            {form.formState.errors.target_url.message}
          </p>
        )}

        {validationRes && (
          <div
            className="mt-3.5 p-3 rounded-lg border text-[12.5px] space-y-1"
            style={{
              borderColor: validationRes.valid ? 'var(--status-success-border)' : 'var(--sev-critical-border)',
              backgroundColor: validationRes.valid ? 'var(--status-success-bg)' : 'var(--sev-critical-bg)',
            }}
          >
            <div className="font-semibold flex items-center gap-1.5">
              {validationRes.valid ? (
                <>
                  <AppIcon icon={CheckCircle2} variant="inline" style={{ color: 'var(--status-success)' }} />
                  <span>Target passed SSRF & DNS validation</span>
                  <span className="font-mono text-[11.5px] font-normal">
                    ({validationRes.resolved_ips.join(', ')})
                  </span>
                </>
              ) : (
                <>
                  <AppIcon icon={AlertTriangle} variant="inline" style={{ color: 'var(--sev-critical)' }} />
                  <span>Target validation blocked</span>
                </>
              )}
            </div>
            {validationRes.http_status && (
              <div className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                Reachability probe: HTTP <span className="font-mono">{validationRes.http_status}</span>
                {validationRes.redirect_destination && ` • Redirects to ${validationRes.redirect_destination}`}
              </div>
            )}
            {validationRes.errors.map((e, i) => (
              <div key={i} style={{ color: 'var(--sev-critical)' }}>
                {e}
              </div>
            ))}
            {validationRes.warnings.map((w, i) => (
              <div key={i} style={{ color: 'var(--sev-medium)' }}>
                {w}
              </div>
            ))}
          </div>
        )}
      </FrostedComposer>

      {/* Stepper Rail */}
      <nav aria-label="Scan configuration steps" className="ss-card p-2.5 grid grid-cols-2 sm:grid-cols-5 gap-2">
        {steps.map((s) => {
          const active = step === s.num;
          const done = step > s.num;
          return (
            <button
              key={s.label}
              type="button"
              onClick={() => setStep(s.num)}
              className={`flex items-center gap-2 px-3 py-2 rounded-lg text-[12.5px] font-medium cursor-pointer border transition-colors ${
                s.num === 5 ? 'col-span-2 sm:col-span-1' : ''
              }`}
              style={{
                backgroundColor: active ? 'var(--accent-soft)' : 'transparent',
                color: active ? 'var(--accent-primary)' : done ? 'var(--status-success)' : 'var(--text-secondary)',
                borderColor: active ? 'var(--border-frost)' : 'transparent',
              }}
            >
              <span
                className="w-5 h-5 rounded-full flex items-center justify-center text-[11px] font-mono shrink-0 border"
                style={{
                  borderColor: active ? 'var(--accent-primary)' : done ? 'var(--status-success)' : 'var(--border-strong)',
                  backgroundColor: active ? 'var(--accent-primary)' : 'transparent',
                  color: active ? '#fff' : undefined,
                }}
              >
                {done ? <AppIcon icon={Check} variant="inline" /> : s.num}
              </span>
              <span className="truncate">{s.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Configuration Form Body */}
      <form onSubmit={form.handleSubmit(onSubmit)} className="ss-card p-6 space-y-6">
        {submitError && (
          <div
            className="p-3.5 rounded-lg text-[13px] border"
            style={{
              backgroundColor: 'var(--sev-critical-bg)',
              color: 'var(--sev-critical)',
              borderColor: 'var(--sev-critical-border)',
            }}
          >
            {submitError}
          </div>
        )}

        {/* STEP 1 */}
        {step === 1 && (
          <div className="space-y-4">
            <h2 className="fl-card-title">Step 1: Assessment Metadata & Project</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="fl-label block mb-1.5">Scan Name</label>
                <input {...form.register('name')} placeholder="Q4 Staging Security Assessment" className="ss-input" />
                {form.formState.errors.name && (
                  <p className="text-[11.5px] mt-1" style={{ color: 'var(--sev-critical)' }}>
                    {form.formState.errors.name.message}
                  </p>
                )}
              </div>
              <div>
                <label className="fl-label block mb-1.5">Project</label>
                <select {...form.register('project_id')} className="ss-input">
                  <option value="">Select a project...</option>
                  {projectsData?.items.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.environment})
                    </option>
                  ))}
                </select>
                {form.formState.errors.project_id && (
                  <p className="text-[11.5px] mt-1" style={{ color: 'var(--sev-critical)' }}>
                    {form.formState.errors.project_id.message}
                  </p>
                )}
              </div>
              <div className="md:col-span-2">
                <label className="fl-label block mb-1.5">Assessment Description</label>
                <input
                  {...form.register('description')}
                  placeholder="Pre-release verification scope and testing notes"
                  className="ss-input"
                />
              </div>
            </div>
          </div>
        )}

        {/* STEP 2 */}
        {step === 2 && (
          <div className="space-y-4">
            <div>
              <h2 className="fl-card-title">Step 2: Authentication Configuration</h2>
              <p className="text-[13px] mt-1 mb-0" style={{ color: 'var(--text-secondary)' }}>
                Credentials are encrypted at rest and scrubbed from all logs and reports. MFA and CAPTCHA are never bypassed; use Assisted Login when manual browser verification is required.
              </p>
            </div>
            <div>
              <label className="fl-label block mb-1.5">Authentication Method</label>
              <select {...form.register('auth_method')} className="ss-input">
                <option value="none">1. No Authentication (Public Surface Only)</option>
                <option value="form">2. Username and Password Form</option>
                <option value="cookie">3. Session Cookie</option>
                <option value="bearer">4. Bearer Token</option>
                <option value="headers">5. Custom HTTP Headers</option>
                <option value="api">6. API Authentication</option>
                <option value="assisted">7. Manual Browser Authentication / Assisted Login (Playwright storageState)</option>
              </select>
            </div>

            {values.auth_method === 'form' && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5 p-4 rounded-xl fl-frost-surface">
                <div>
                  <label className="fl-label block mb-1.5">Login URL</label>
                  <input {...form.register('login_url')} placeholder="https://staging.example.com/login" className="ss-input font-mono" />
                </div>
                <div>
                  <label className="fl-label block mb-1.5">Post-Login URL (optional)</label>
                  <input {...form.register('post_login_url')} placeholder="https://staging.example.com/dashboard" className="ss-input font-mono" />
                </div>
                <div>
                  <label className="fl-label block mb-1.5">Test Username</label>
                  <input {...form.register('username')} className="ss-input" autoComplete="off" />
                </div>
                <div>
                  <label className="fl-label block mb-1.5">Test Password</label>
                  <input type="password" {...form.register('password')} className="ss-input" autoComplete="new-password" />
                </div>
                <div>
                  <label className="fl-label block mb-1.5">Username Selector (CSS)</label>
                  <input {...form.register('username_selector')} placeholder='input[name="email"]' className="ss-input font-mono" />
                </div>
                <div>
                  <label className="fl-label block mb-1.5">Password Selector (CSS)</label>
                  <input {...form.register('password_selector')} placeholder='input[type="password"]' className="ss-input font-mono" />
                </div>
                <div>
                  <label className="fl-label block mb-1.5">Submit Selector (CSS)</label>
                  <input {...form.register('submit_selector')} placeholder='button[type="submit"]' className="ss-input font-mono" />
                </div>
                <div>
                  <label className="fl-label block mb-1.5">Successful Login Indicator</label>
                  <input {...form.register('success_indicator')} placeholder="Sign out" className="ss-input" />
                </div>
                <div className="md:col-span-2">
                  <label className="fl-label block mb-1.5">Logged-Out Indicator</label>
                  <input {...form.register('logged_out_indicator')} placeholder="Please sign in" className="ss-input" />
                </div>
              </div>
            )}

            {values.auth_method === 'cookie' && (
              <div className="p-4 rounded-xl fl-frost-surface">
                <label className="fl-label block mb-1.5">Session Cookie Header</label>
                <input type="password" {...form.register('cookie_header')} placeholder="sessionid=..." className="ss-input font-mono" />
              </div>
            )}

            {values.auth_method === 'bearer' && (
              <div className="p-4 rounded-xl fl-frost-surface">
                <label className="fl-label block mb-1.5">Bearer Token (encrypted at rest)</label>
                <input type="password" {...form.register('bearer_token')} placeholder="eyJ..." className="ss-input font-mono" />
              </div>
            )}

            {(values.auth_method === 'headers' || values.auth_method === 'api') && (
              <div className="p-4 rounded-xl fl-frost-surface">
                <label className="fl-label block mb-1.5">Custom HTTP Headers (JSON object)</label>
                <textarea rows={3} {...form.register('custom_headers_json')} placeholder='{"X-API-Key": "..."}' className="ss-input font-mono" />
              </div>
            )}

            {values.auth_method === 'assisted' && (
              <div className="p-4 rounded-xl fl-frost-surface">
                <label className="fl-label block mb-1.5">Assisted Browser Session State (Playwright storageState JSON)</label>
                <textarea rows={4} {...form.register('assisted_storage_state_json')} placeholder='{"cookies": [...], "origins": [...]}' className="ss-input font-mono" />
              </div>
            )}
          </div>
        )}

        {/* STEP 3 */}
        {step === 3 && (
          <div className="space-y-4">
            <h2 className="fl-card-title">Step 3: Authorized Scan Scope & Limits</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="fl-label block mb-1.5">Approved Domains (comma-separated)</label>
                <input {...form.register('approved_domains_csv')} placeholder="staging.example.com" className="ss-input font-mono" />
              </div>
              <div>
                <label className="fl-label block mb-1.5">OpenAPI / Swagger URL (optional)</label>
                <input {...form.register('openapi_spec_url')} placeholder="https://staging.example.com/openapi.json" className="ss-input font-mono" />
              </div>
              <div>
                <label className="fl-label block mb-1.5">Included URL Patterns (one per line)</label>
                <textarea rows={3} {...form.register('include_patterns_text')} placeholder="*/app/*&#10;*/api/*" className="ss-input font-mono" />
              </div>
              <div>
                <label className="fl-label block mb-1.5">Additional Excluded Patterns (one per line)</label>
                <textarea rows={3} {...form.register('exclude_patterns_text')} placeholder="*/internal/*" className="ss-input font-mono" />
              </div>
            </div>

            <div>
              <div className="fl-label mb-2">Predefined Safety Exclusions</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {PREDEFINED_EXCLUSIONS.map((item) => (
                  <label
                    key={item.value}
                    className="flex items-center gap-2.5 text-[12.5px] p-3 rounded-lg border cursor-pointer fl-table-row"
                    style={{ borderColor: 'var(--border-color)' }}
                  >
                    <input
                      type="checkbox"
                      checked={selectedPredefined.includes(item.value)}
                      onChange={() => togglePredefined(item.value)}
                    />
                    <span>{item.label}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3.5">
              <div>
                <label className="fl-label block mb-1.5">Max Crawl Depth</label>
                <input type="number" {...form.register('max_crawl_depth', { valueAsNumber: true })} className="ss-input font-mono" />
              </div>
              <div>
                <label className="fl-label block mb-1.5">Max Pages</label>
                <input type="number" {...form.register('max_pages', { valueAsNumber: true })} className="ss-input font-mono" />
              </div>
              <div>
                <label className="fl-label block mb-1.5">Max Req / Sec</label>
                <input type="number" step="0.5" {...form.register('max_requests_per_second', { valueAsNumber: true })} className="ss-input font-mono" />
              </div>
              <div>
                <label className="fl-label block mb-1.5">Duration Limit (s)</label>
                <input type="number" {...form.register('scan_duration_limit_seconds', { valueAsNumber: true })} className="ss-input font-mono" />
              </div>
            </div>
          </div>
        )}

        {/* STEP 4 */}
        {step === 4 && (
          <div className="space-y-4">
            <h2 className="fl-card-title">Step 4: Scan Profile & Active Testing Controls</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              {(Object.keys(PROFILE_META) as ScanProfile[]).map((key) => {
                const meta = PROFILE_META[key];
                const selected = values.scan_profile === key;
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => {
                      form.setValue('scan_profile', key);
                      if (key === 'passive') form.setValue('allow_active_scanning', false);
                    }}
                    className={`text-left p-4 rounded-xl border cursor-pointer transition-all ${
                      selected ? 'fl-frost-surface' : ''
                    }`}
                    style={{
                      borderColor: selected ? 'var(--accent-primary)' : 'var(--border-color)',
                      backgroundColor: selected ? undefined : 'var(--bg-surface)',
                    }}
                  >
                    <div className="text-[13.5px] font-semibold" style={{ color: selected ? 'var(--accent-primary)' : 'var(--text-primary)' }}>
                      {meta.title}
                    </div>
                    <div className="text-[12px] mt-1" style={{ color: 'var(--text-secondary)' }}>
                      {meta.impact}
                    </div>
                    <div className="text-[11.5px] mt-1.5 font-medium" style={{ color: 'var(--text-primary)' }}>
                      Safety: {meta.safety}
                    </div>
                    <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
                      {meta.coverage}
                    </div>
                  </button>
                );
              })}
            </div>

            {values.scan_profile !== 'passive' && (
              <label
                className="flex items-start gap-3 p-4 rounded-xl border cursor-pointer"
                style={{ borderColor: 'var(--sev-medium-border)', backgroundColor: 'var(--sev-medium-bg)' }}
              >
                <input type="checkbox" {...form.register('allow_active_scanning')} className="mt-1" />
                <div className="text-[12.5px]">
                  <div className="font-semibold" style={{ color: 'var(--sev-medium)' }}>
                    Explicitly Enable Non-Destructive Active Scanning
                  </div>
                  <div className="mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                    Active testing is never enabled silently. Checking this authorizes safe active probes and OWASP ZAP active rules within approved scope (excludes DoS, brute-force, and destructive operations).
                  </div>
                </div>
              </label>
            )}
          </div>
        )}

        {/* STEP 5 */}
        {step === 5 && (
          <div className="space-y-4">
            <h2 className="fl-card-title">Step 5: Review & Explicit Authorization</h2>
            <div
              className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12.5px] p-4 rounded-xl border"
              style={{ borderColor: 'var(--border-color)', backgroundColor: 'var(--bg-secondary)' }}
            >
              <div>
                <strong>Target URL:</strong> <span className="font-mono">{values.target_url || 'Not specified'}</span>
              </div>
              <div>
                <strong>Environment:</strong> <span className="uppercase font-mono">{values.environment}</span>
              </div>
              <div>
                <strong>Authentication:</strong> {values.auth_method}
              </div>
              <div>
                <strong>Scan Profile:</strong> {PROFILE_META[values.scan_profile].title}
              </div>
              <div>
                <strong>Active Scanning:</strong> {values.allow_active_scanning ? 'Explicitly Authorized' : 'Disabled (Passive/Safe Only)'}
              </div>
              <div>
                <strong>Limits:</strong> Depth {values.max_crawl_depth} • Max {values.max_pages} pages • {values.max_requests_per_second} req/s
              </div>
              <div className="md:col-span-2">
                <strong>Approved Domains:</strong> <span className="font-mono">{values.approved_domains_csv || 'Derived from target URL'}</span>
              </div>
              <div className="md:col-span-2">
                <strong>Exclusions:</strong> <span className="font-mono">{selectedPredefined.join(', ')}</span>
              </div>
            </div>

            {values.environment === 'production' && (
              <label
                className="flex items-start gap-3 p-4 rounded-xl border cursor-pointer"
                style={{ borderColor: 'var(--sev-critical-border)', backgroundColor: 'var(--sev-critical-bg)' }}
              >
                <input type="checkbox" {...form.register('production_safeguard_confirmed')} className="mt-1" />
                <div className="text-[12.5px]">
                  <div className="font-semibold" style={{ color: 'var(--sev-critical)' }}>
                    Production Safeguard Confirmation Required
                  </div>
                  <div style={{ color: 'var(--text-secondary)' }}>
                    I confirm this production assessment uses conservative rate limits and approved change-window authorization.
                  </div>
                </div>
              </label>
            )}

            <label className="flex items-start gap-3 p-4 rounded-xl border cursor-pointer fl-frost-surface">
              <input type="checkbox" {...form.register('authorization_confirmed')} className="mt-1" />
              <div className="text-[12.5px]">
                <div className="font-semibold flex items-center gap-1.5">
                  <AppIcon icon={ShieldCheck} variant="inline" style={{ color: 'var(--accent-primary)' }} />
                  Explicit Testing Authorization Confirmation
                </div>
                <div className="mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                  I confirm that I am authorized to perform automated security testing against the configured target and scope.
                </div>
              </div>
            </label>
          </div>
        )}

        {/* Footer Controls */}
        <div className="flex items-center justify-between pt-4 border-t" style={{ borderColor: 'var(--border-color)' }}>
          <button
            type="button"
            disabled={step === 1}
            onClick={() => setStep((s) => Math.max(1, s - 1))}
            className="ss-btn-secondary"
          >
            <AppIcon icon={ChevronLeft} variant="inline" />
            Previous
          </button>

          {step < 5 ? (
            <button type="button" onClick={() => setStep((s) => Math.min(5, s + 1))} className="ss-btn-primary">
              Next Step
              <AppIcon icon={ChevronRight} variant="inline" />
            </button>
          ) : (
            <button
              type="submit"
              disabled={
                submitting ||
                !values.authorization_confirmed ||
                (values.environment === 'production' && !values.production_safeguard_confirmed)
              }
              className="ss-btn-primary"
            >
              <AppIcon icon={Play} variant="inline" />
              {submitting ? 'Launching Scan...' : 'Start Authorized Scan'}
            </button>
          )}
        </div>
      </form>
    </div>
  );
}
