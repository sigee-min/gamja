import * as React from 'react';
import { AlertCircle, ArrowRight, ChevronDown, Globe, LogIn } from 'lucide-react';
import { GamjaMark } from '@/components/brand/GamjaMark';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, login } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AuthStatus, Locale, Session } from '@/lib/types';
import { LoginBrandPanel } from './LoginBrandPanel';

export interface LoginViewProps {
  authStatus: AuthStatus | null;
  locale: Locale;
  onLocaleChange: (next: Locale) => void;
  onLoginSuccess: (session: Session) => void;
  initialError?: string;
}

export function LoginView({
  authStatus,
  locale,
  onLocaleChange,
  onLoginSuccess,
  initialError = '',
}: LoginViewProps) {
  const [password, setPassword] = React.useState('');
  const loginAction = useAsyncAction({
    initialError: initialError || null,
    mapError: (err) => {
      if (err instanceof ApiError) {
        if (err.status === 429) return t('login.err_rate_limited', undefined, locale);
        if (err.status === 0 || err.status >= 500) return t('login.err_unavailable', undefined, locale);
        return t('login.err_invalid', undefined, locale);
      }
      return t('login.err_unavailable', undefined, locale);
    },
  });
  const { setError: setLoginError } = loginAction;
  const busy = loginAction.loading;
  const error = loginAction.error;
  const passwordInputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (initialError) setLoginError(initialError);
  }, [initialError, setLoginError]);

  const oidcEnabled = authStatus?.oidc_configured === true;
  const samlEnabled = authStatus?.saml_configured === true;
  const localEnabled =
    authStatus === null ||
    (authStatus.local_admin_initialized && !authStatus.local_admin_disabled);
  const ssoEnabled = oidcEnabled || samlEnabled;
  const anyEnabled = localEnabled || ssoEnabled;
  // With SSO configured the local admin form sits behind a disclosure link; without SSO it
  // is the only way in and renders directly.
  const [localExpanded, setLocalExpanded] = React.useState(false);
  const showLocalForm = localEnabled && (!ssoEnabled || localExpanded);

  React.useEffect(() => {
    if (localExpanded) passwordInputRef.current?.focus();
  }, [localExpanded]);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !password) return;
    const res = await loginAction.run(() => login(password));
    if (res.ok) {
      setPassword('');
      onLoginSuccess(res.value);
    } else if (!res.aborted) {
      setPassword('');
      passwordInputRef.current?.focus();
    }
  }

  const subtitle = ssoEnabled
    ? t('login.subtitle_sso', undefined, locale)
    : t('login.subtitle_local', undefined, locale);

  return (
    <div className="grid min-h-screen bg-bg text-ink lg:grid-cols-[26rem_minmax(0,1fr)]">
      <LoginBrandPanel locale={locale} />

      <div className="login-backdrop flex min-h-screen flex-col items-center px-4">
        <main className="flex w-full max-w-[22rem] flex-1 flex-col justify-center py-12">
          <div className="space-y-8">
            <header className="login-enter flex flex-col items-center text-center lg:items-start lg:text-left">
              <a href="/console/" aria-label="Gamja" className="mb-6 inline-flex lg:hidden">
                <span className="brand-pop">
                  <span className="brand-float block">
                    <GamjaMark liveEyes eyeClassName="fill-control" className="h-12 w-auto text-ink" />
                  </span>
                </span>
              </a>
              <h1 className="text-2xl font-semibold tracking-tight">
                {t('login.title', undefined, locale)}
              </h1>
              <p className="mt-2 text-sm text-ink3">{subtitle}</p>
            </header>

            <section className="login-enter space-y-4 rounded-lg border border-line bg-card p-4 [animation-delay:90ms]">
              {ssoEnabled && (
                <div className="space-y-2">
                  {oidcEnabled && (
                    <a
                      href="/auth/oidc/start"
                      className="group inline-flex h-10 w-full items-center justify-between rounded-lg bg-ink px-4 text-sm font-medium text-onaction transition hover:bg-ink"
                    >
                      <span>{t('login.oidc', undefined, locale)}</span>
                      <ArrowRight className="h-4 w-4 transition group-hover:translate-x-0.5" />
                    </a>
                  )}
                  {samlEnabled && (
                    <a
                      href="/auth/saml/start"
                      className="group inline-flex h-10 w-full items-center justify-between rounded-lg border border-line bg-card px-4 text-sm font-medium text-ink transition hover:border-control hover:bg-sunk"
                    >
                      <span>
                        {authStatus?.saml_label
                          ? t('login.sign_in_with', { provider: authStatus.saml_label }, locale)
                          : t('login.saml', undefined, locale)}
                      </span>
                      <ArrowRight className="h-4 w-4 text-ink3 transition group-hover:translate-x-0.5" />
                    </a>
                  )}
                </div>
              )}

              {localEnabled && ssoEnabled && (
                <div className="flex justify-center">
                  <button
                    type="button"
                    aria-expanded={localExpanded}
                    aria-controls="login-local-form"
                    onClick={() => setLocalExpanded((v) => !v)}
                    className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-sm font-medium text-ink3 transition hover:text-ink"
                  >
                    {t('login.local', undefined, locale)}
                    <ChevronDown
                      className={`h-3.5 w-3.5 transition ${localExpanded ? 'rotate-180' : ''}`}
                    />
                  </button>
                </div>
              )}

              {showLocalForm && (
                <form
                  id="login-local-form"
                  onSubmit={handleSubmit}
                  className={`space-y-3 ${ssoEnabled ? 'animate-[fade-in_180ms_ease-out] border-t border-line pt-4' : ''}`}
                >
                  {/* The local account is always `admin`; password managers still need the pair. */}
                  <input type="hidden" name="username" value="admin" autoComplete="username" />
                  <div className="space-y-2">
                    <div className="flex items-baseline justify-between gap-2">
                      <label htmlFor="login-password" className="text-sm font-medium text-ink">
                        {t('login.password', undefined, locale)}
                      </label>
                      <span className="text-xs text-ink3">
                        {t('login.admin_account', undefined, locale)}
                      </span>
                    </div>
                    <Input
                      ref={passwordInputRef}
                      id="login-password"
                      name="password"
                      type="password"
                      required
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      disabled={busy}
                      className="h-10 rounded-lg"
                    />
                  </div>
                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    className="h-10 w-full rounded-lg"
                    disabled={!password}
                    loading={busy}
                    icon={LogIn}
                  >
                    {t('login.submit', undefined, locale)}
                  </Button>
                </form>
              )}

              {error && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-bad bg-bad-soft px-3 py-3 text-sm text-bad"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              {!anyEnabled && (
                <div className="rounded-lg border border-line bg-bg px-3 py-3 text-center text-sm text-ink3">
                  {t('login.unavailable', undefined, locale)}
                </div>
              )}
            </section>
          </div>
        </main>

        <footer className="login-enter flex items-center justify-center pb-6 [animation-delay:180ms]">
          <Select
            tone="light"
            value={locale}
            onValueChange={(value) => onLocaleChange(value === 'ko' ? 'ko' : 'en')}
          >
            <SelectTrigger
              size="sm"
              aria-label={t('nav.language', undefined, locale)}
              className="w-auto border-transparent bg-transparent text-ink3 hover:text-ink"
            >
              <Globe className="mr-2 inline-block h-3.5 w-3.5 align-[-2px]" />
              <SelectValue />
            </SelectTrigger>
            <SelectContent tone="light">
              <SelectItem value="en">English</SelectItem>
              <SelectItem value="ko">한국어</SelectItem>
            </SelectContent>
          </Select>
        </footer>
      </div>
    </div>
  );
}
