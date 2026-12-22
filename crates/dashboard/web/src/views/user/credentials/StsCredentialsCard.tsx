import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { CommandBlock } from '@/components/user/CommandBlock';
import { Facts } from '@/components/user/Facts';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ApiError, issueUserStsCredentials } from '@/lib/api';
import { toError } from '@/lib/api/client';
import { t } from '@/lib/i18n';
import type { Locale, StsCredentialsResponse, UserEndpointsResponse } from '@/lib/types';
import { BrowserError } from '../browser/BrowserError';
import { localTime } from '../localTime';

type Scope = 'all' | 's3' | 'dynamodb';

export interface StsCredentialsCardProps {
  csrfToken: string;
  locale: Locale;
  endpoints?: UserEndpointsResponse;
}

export function StsCredentialsCard({ csrfToken, locale, endpoints }: StsCredentialsCardProps) {
  const [scope, setScope] = React.useState<Scope>('all');
  const [duration, setDuration] = React.useState('3600');
  const [sessionName, setSessionName] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<Error | null>(null);
  const [issued, setIssued] = React.useState<{ credentials: StsCredentialsResponse; scope: Scope } | null>(null);

  async function handleIssue(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const credentials = await issueUserStsCredentials(
        {
          scope,
          duration_secs: Number(duration),
          ...(sessionName.trim() ? { role_session_name: sessionName.trim() } : {}),
        },
        csrfToken,
      );
      setIssued({ credentials, scope });
    } catch (err) {
      setError(toError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('userView.key_title', undefined, locale)}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-6 text-sm">
        <form onSubmit={handleIssue} className="space-y-3">
          <p className="text-ink2">{t('userView.key_intro', undefined, locale)}</p>
          <div className="grid gap-3 md:grid-cols-3">
            <FormField label={t('userView.key_scope', undefined, locale)}>
              {(field) => (
                <Select value={scope} onValueChange={(v) => setScope(v as Scope)}>
                  <SelectTrigger {...field}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(['all', 's3', 'dynamodb'] as const).map((v) => (
                      <SelectItem key={v} value={v}>
                        {t(`userView.scope_${v}`, undefined, locale)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </FormField>
            <FormField label={t('userView.key_duration', undefined, locale)}>
              {(field) => (
                <Select value={duration} onValueChange={setDuration}>
                  <SelectTrigger {...field}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="900">{t('credentials.dur_15m', undefined, locale)}</SelectItem>
                    <SelectItem value="3600">{t('credentials.dur_1h', undefined, locale)}</SelectItem>
                  </SelectContent>
                </Select>
              )}
            </FormField>
            <FormField label={t('userView.key_name', undefined, locale)}>
              {(field) => (
                <Input
                  {...field}
                  value={sessionName}
                  onChange={(e) => setSessionName(e.target.value)}
                  minLength={2}
                  maxLength={64}
                  pattern="[A-Za-z0-9_+=,.@\-]+"
                  title={t('userView.key_name_rule', undefined, locale)}
                  placeholder="ci-runner"
                />
              )}
            </FormField>
          </div>
          <Button type="submit" variant="primary" loading={busy}>
            {t('userView.key_create', undefined, locale)}
          </Button>
        </form>
        {error && (
          <BrowserError
            error={error}
            title={
              error instanceof ApiError
                ? t('credentials.sts_failed_status', { status: error.status }, locale)
                : t('credentials.sts_failed', undefined, locale)
            }
          />
        )}
        {issued && <IssuedKey {...issued} endpoints={endpoints} locale={locale} />}
      </CardContent>
    </Card>
  );
}

function IssuedKey({
  credentials,
  scope,
  endpoints,
  locale,
}: {
  credentials: StsCredentialsResponse;
  scope: Scope;
  endpoints?: UserEndpointsResponse;
  locale: Locale;
}) {
  // The key is what the person waits for: go to it, also with a screen reader.
  const heading = React.useRef<HTMLHeadingElement>(null);
  React.useEffect(() => heading.current?.focus(), [credentials]);
  const s3 = scope !== 'dynamodb' && endpoints?.s3;
  const table = scope !== 's3' && (endpoints?.table || endpoints?.dynamodb);
  const env = [
    `export AWS_ACCESS_KEY_ID="${credentials.access_key_id}"`,
    `export AWS_SECRET_ACCESS_KEY="${credentials.secret_access_key}"`,
    `export AWS_SESSION_TOKEN="${credentials.session_token}"`,
    'export AWS_REGION="us-east-1"',
    s3 && `export AWS_ENDPOINT_URL_S3="${s3}"`,
    table && `export AWS_ENDPOINT_URL_DYNAMODB="${table}"`,
  ]
    .filter(Boolean)
    .join('\n');
  const until = localTime(
    typeof credentials.expiration === 'number' ? credentials.expiration * 1000 : Date.parse(credentials.expiration),
  );
  // The shell that has the key fills in its ID, so the command also works after this page is gone.
  const revoke = `curl -X POST '${window.location.origin}/auth/revoke' -H 'Origin: ${window.location.origin}' --cookie "$CONSOLE_COOKIE" -H "X-CSRF-Token: $CSRF_TOKEN" --json "{\\"access_key_id\\":\\"$AWS_ACCESS_KEY_ID\\"}"`;

  return (
    <section className="space-y-4 border-t border-line pt-4">
      <h3 ref={heading} tabIndex={-1} className="text-base font-semibold">{t('userView.key_ready', undefined, locale)}</h3>
      <Facts
        items={[
          [t('userView.key_may', undefined, locale), t(`userView.may_${scope}`, undefined, locale)],
          [t('userView.key_until', undefined, locale), until],
        ]}
      />
      <CommandBlock
        label={t('userView.key_env', undefined, locale)}
        copyLabel={t('userView.copy_env', undefined, locale)}
        text={env}
      />
      {!s3 && !table && <p className="text-warn">{t('userView.key_no_endpoint', undefined, locale)}</p>}
      <CommandBlock
        label={t('userView.key_try', undefined, locale)}
        copyLabel={t('userView.copy_try', undefined, locale)}
        text={scope === 'dynamodb' ? 'aws dynamodb list-tables' : 'aws s3 ls'}
      />
      <CommandBlock
        label={t('userView.key_revoke', undefined, locale)}
        copyLabel={t('userView.copy_revoke', undefined, locale)}
        text={revoke}
      />
      <p className="text-ink2">{t('userView.key_revoke_hint', { time: until }, locale)}</p>
    </section>
  );
}
