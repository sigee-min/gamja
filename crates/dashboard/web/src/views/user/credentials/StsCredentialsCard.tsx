import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { useNotifications } from '@/components/shared/notifications';
import { CommandBlock } from '@/components/shared/CommandBlock';
import { Facts } from '@/components/user/Facts';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ApiError, issueUserStsCredentials, revokeUserStsCredentials } from '@/lib/api';
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, StsCredentialsResponse, UserEndpointsResponse } from '@/lib/types';

type Scope = 'all' | 's3' | 'dynamodb';

/** One created key, with the token of the session that created it. */
interface Issuance {
  credentials: StsCredentialsResponse;
  scope: Scope;
  csrfToken: string;
}

const maskedId = ({ access_key_id: id }: StsCredentialsResponse) => `${id.slice(0, 4)}…${id.slice(-4)}`;

const worksUntil = ({ expiration }: StsCredentialsResponse) =>
  utcTimestamp(typeof expiration === 'number' ? expiration * 1000 : Date.parse(expiration));

export interface StsCredentialsCardProps {
  csrfToken: string;
  locale: Locale;
  endpoints?: UserEndpointsResponse;
  /** The server lets only console administrators revoke, and may still refuse them. */
  canRevoke: boolean;
}

export function StsCredentialsCard({ csrfToken, locale, endpoints, canRevoke }: StsCredentialsCardProps) {
  const [scope, setScope] = React.useState<Scope>('all');
  const [duration, setDuration] = React.useState('3600');
  const [sessionName, setSessionName] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [issued, setIssued] = React.useState<Issuance | null>(null);
  const [revoking, setRevoking] = React.useState<Issuance | null>(null);
  const title = React.useRef<HTMLHeadingElement>(null);
  const { done, failed } = useNotifications();

  async function handleIssue(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    const operation = { action: t('userView.key_create', undefined, locale) };
    setBusy(true);
    try {
      const credentials = await issueUserStsCredentials(
        {
          scope,
          duration_secs: Number(duration),
          ...(sessionName.trim() ? { role_session_name: sessionName.trim() } : {}),
        },
        csrfToken,
      );
      setIssued({ credentials, scope, csrfToken });
    } catch (err) {
      failed(operation, err);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(target: Issuance) {
    const operation = {
      action: t('userView.key_revoke', undefined, locale),
      target: maskedId(target.credentials),
    };
    setRevoking(target);
    try {
      await revokeUserStsCredentials(target.credentials.access_key_id, target.csrfToken);
      done(operation);
      // A newer key may be on the page by now; only the revoked one goes.
      setIssued((current) => (current === target ? null : current));
    } catch (err) {
      // The server answers 401 to an ended session and also to an administrator without the right.
      const refused = err instanceof ApiError && (err.status === 401 || err.status === 403);
      failed(operation, err, {
        note: t(
          refused ? 'userView.revoke_refused_body' : 'userView.revoke_unknown_body',
          { time: worksUntil(target.credentials) },
          locale,
        ),
      });
    } finally {
      setRevoking(null);
    }
  }

  // The revoked key takes its focused control with it.
  const focusTitle = () => title.current?.focus({ preventScroll: true });
  React.useEffect(
    () => () => {
      if (issued && document.activeElement === document.body) focusTitle();
    },
    [issued],
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle ref={title} tabIndex={-1}>{t('userView.key_title', undefined, locale)}</CardTitle>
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
        {issued && (
          <IssuedKey
            // A newer key or a lost right starts over, without an open question.
            key={`${issued.credentials.access_key_id} ${canRevoke}`}
            {...issued}
            endpoints={endpoints}
            locale={locale}
            pending={revoking !== null}
            onRevoke={canRevoke ? () => void handleRevoke(issued) : undefined}
            focusTitle={focusTitle}
          />
        )}
        {revoking && (
          <p role="status" className="text-ink2">
            {t('userView.revoke_pending', { id: maskedId(revoking.credentials) }, locale)}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

function IssuedKey({
  credentials,
  scope,
  endpoints,
  locale,
  pending,
  onRevoke,
  focusTitle,
}: {
  credentials: StsCredentialsResponse;
  scope: Scope;
  endpoints?: UserEndpointsResponse;
  locale: Locale;
  /** A revocation has no answer yet; it can be that of an earlier key. */
  pending: boolean;
  /** Missing for a person who may not revoke. */
  onRevoke?: () => void;
  focusTitle: () => void;
}) {
  const [asking, setAsking] = React.useState(false);
  const confirmed = React.useRef(false);
  const revokeButton = React.useRef<HTMLButtonElement>(null);
  // The key is what the person waits for: go to it, also with a screen reader.
  const heading = React.useRef<HTMLHeadingElement>(null);
  React.useEffect(() => heading.current?.focus(), [credentials]);
  // One choice per service, for the exported address and for the command that tries it.
  const s3 = scope !== 'dynamodb' && endpoints?.s3?.trim();
  const table = scope !== 's3' && (endpoints?.table?.trim() || endpoints?.dynamodb?.trim());
  // ":?" stops the shell before the CLI could fall back to its default destination.
  const trial =
    (s3 && 'aws s3 ls --endpoint-url "${AWS_ENDPOINT_URL_S3:?}"') ||
    (table && 'aws dynamodb list-tables --endpoint-url "${AWS_ENDPOINT_URL_DYNAMODB:?}"');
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
  const until = worksUntil(credentials);

  function confirm() {
    if (confirmed.current) return;
    confirmed.current = true;
    onRevoke?.();
  }

  // After Cancel focus returns to the button. A confirmed question leads to its result, and a
  // question that ended with its section leaves focus on the new one.
  function returnFocus(event: Event) {
    if (confirmed.current) focusTitle();
    else if (revokeButton.current) return;
    event.preventDefault();
  }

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
      {trial ? (
        <CommandBlock
          label={t('userView.key_try', undefined, locale)}
          copyLabel={t('userView.copy_try', undefined, locale)}
          text={trial}
        />
      ) : (
        <p className="text-warn">{t('userView.key_no_endpoint', undefined, locale)}</p>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-ink2">
          {t('userView.key_expiry', { time: until }, locale)}
          {!onRevoke && ` ${t('userView.key_ask_admin', undefined, locale)}`}
        </p>
        {onRevoke && (
          <Button
            ref={revokeButton}
            disabled={pending}
            onClick={() => {
              confirmed.current = false;
              setAsking(true);
            }}
          >
            {t('userView.key_revoke', undefined, locale)}
          </Button>
        )}
      </div>
      <AlertDialog open={asking} onOpenChange={setAsking}>
        <AlertDialogContent onCloseAutoFocus={returnFocus}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('userView.revoke_ask', { id: maskedId(credentials) }, locale)}</AlertDialogTitle>
            <AlertDialogDescription>{t('userView.revoke_effect', undefined, locale)}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={confirm}>
              {t('userView.key_revoke', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}
