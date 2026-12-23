import * as React from 'react';
import { EntryPage } from '@/components/layout/BootStatusCard';
import { setTheme, THEMES, type Theme, useTheme } from '@/components/layout/theme';
import { FormField } from '@/components/shared/FormField';
import { useNotifications } from '@/components/shared/notifications';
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
import { LOCALES, t } from '@/lib/i18n';
import type { AuthStatus, Locale, Session } from '@/lib/types';
import { cn } from '@/lib/utils';

const SSO_CLASSES =
  'flex h-11 items-center justify-center rounded-md border px-4 text-center text-sm font-medium transition';
const FILLED_CLASSES = 'border-transparent bg-action text-onaction hover:bg-action/88';
const OUTLINE_CLASSES = 'border-control bg-card hover:bg-sunk';

export interface LoginViewProps {
  authStatus: AuthStatus | null;
  locale: Locale;
  onLocaleChange: (next: Locale) => void;
  onLoginSuccess: (session: Session) => void;
  /** The last session ended; a first visit says nothing. */
  expired?: boolean;
}

export function LoginView({
  authStatus,
  locale,
  onLocaleChange,
  onLoginSuccess,
  expired = false,
}: LoginViewProps) {
  const [password, setPassword] = React.useState('');
  const loginAction = useAsyncAction();
  const busy = loginAction.loading;
  const { failed } = useNotifications();
  const [invalid, setInvalid] = React.useState(false);
  const theme = useTheme();
  const passwordInputRef = React.useRef<HTMLInputElement>(null);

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
    setInvalid(false);
    const res = await loginAction.run(() => login(password), {
      onError: (err) => {
        const refused = err instanceof ApiError && err.status >= 400 && err.status < 500;
        const limited = refused && err.status === 429;
        if (refused && !limited) setInvalid(true);
        else {
          failed({ action: t('login.submit', undefined, locale), reads: true }, err, {
            note: t(limited ? 'login.err_rate_limited' : 'login.err_unavailable', undefined, locale),
          });
        }
      },
    });
    if (res.ok) {
      setPassword('');
      onLoginSuccess(res.value);
    } else if (!res.aborted) {
      setPassword('');
      passwordInputRef.current?.focus();
    }
  }

  return (
    <EntryPage
      title={t('login.title', undefined, locale)}
      footer={
        <>
          <Select value={locale} onValueChange={(value) => onLocaleChange(value as Locale)}>
            <SelectTrigger
              size="sm"
              aria-label={t('nav.language', undefined, locale)}
              className="w-auto"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {LOCALES.map((option) => (
                <SelectItem key={option.value} value={option.value}>
                  {option.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={theme} onValueChange={(value) => setTheme(value as Theme)}>
            <SelectTrigger
              size="sm"
              aria-label={t('nav.theme', undefined, locale)}
              className="w-auto"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {THEMES.map((option) => (
                <SelectItem key={option} value={option}>
                  {t(`nav.theme_${option}`, undefined, locale)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </>
      }
    >
      {expired && (
        <p role="alert" className="rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn">
          {t('login.expired', undefined, locale)}
        </p>
      )}

      {oidcEnabled && (
        <a href="/auth/oidc/start" className={cn(SSO_CLASSES, FILLED_CLASSES)}>
          {t('login.oidc', undefined, locale)}
        </a>
      )}
      {samlEnabled && (
        <a
          href="/auth/saml/start"
          className={cn(SSO_CLASSES, oidcEnabled ? OUTLINE_CLASSES : FILLED_CLASSES)}
        >
          {authStatus?.saml_label
            ? t('login.sign_in_with', { provider: authStatus.saml_label }, locale)
            : t('login.saml', undefined, locale)}
        </a>
      )}

      {localEnabled && ssoEnabled && (
        <Button
          variant="ghost"
          aria-expanded={localExpanded}
          aria-controls="login-local-form"
          onClick={() => setLocalExpanded((v) => !v)}
          className="w-full"
        >
          {t('login.local', undefined, locale)}
        </Button>
      )}

      {showLocalForm && (
        <form id="login-local-form" onSubmit={handleSubmit} className="space-y-4">
          {/* The local account is always `admin`; password managers still need the pair. */}
          <input type="hidden" name="username" value="admin" autoComplete="username" />
          <FormField
            label={t('login.password', undefined, locale)}
            error={invalid ? t('login.err_invalid', undefined, locale) : null}
          >
            {(control) => (
              <Input
                {...control}
                ref={passwordInputRef}
                name="password"
                type="password"
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={busy}
                className="h-11"
              />
            )}
          </FormField>
          <Button
            type="submit"
            variant={ssoEnabled ? 'secondary' : 'primary'}
            className="h-11 w-full"
            disabled={!password}
            loading={busy}
          >
            {t('login.submit', undefined, locale)}
          </Button>
        </form>
      )}

      {!anyEnabled && (
        <p className="text-sm text-ink2">{t('login.unavailable', undefined, locale)}</p>
      )}
    </EntryPage>
  );
}
