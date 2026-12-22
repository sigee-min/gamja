import * as React from 'react';
import { Copy, KeyRound } from 'lucide-react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ApiError, issueUserStsCredentials } from '@/lib/api';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, StsCredentialsResponse } from '@/lib/types';

export interface StsCredentialsCardProps {
  csrfToken: string;
  locale: Locale;
}

export function StsCredentialsCard({ csrfToken, locale }: StsCredentialsCardProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [stsScope, setStsScope] = React.useState<'all' | 's3' | 'dynamodb'>('all');
  const [stsDuration, setStsDuration] = React.useState('3600');
  const [stsSessionName, setStsSessionName] = React.useState('');
  const [stsBusy, setStsBusy] = React.useState(false);
  const [stsCreds, setStsCreds] = React.useState<StsCredentialsResponse | null>(null);

  async function handleIssueSts(e: React.FormEvent) {
    e.preventDefault();
    if (stsBusy) return;
    setStsBusy(true);
    try {
      const res = await issueUserStsCredentials(
        {
          scope: stsScope,
          duration_secs: Math.max(900, Number(stsDuration) || 3600),
          ...(stsSessionName.trim() ? { role_session_name: stsSessionName.trim() } : {}),
        },
        csrfToken,
      );
      setStsCreds(res);
      toast(t('credentials.sts_issued', undefined, locale), 'success');
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('credentials.sts_failed_status', { status: err.status }, locale)
          : t('credentials.sts_failed', undefined, locale),
        err,
      );
    } finally {
      setStsBusy(false);
    }
  }

  const stsExportSnippet = stsCreds
    ? `export AWS_ACCESS_KEY_ID="${stsCreds.access_key_id}"\nexport AWS_SECRET_ACCESS_KEY="${stsCreds.secret_access_key}"\nexport AWS_SESSION_TOKEN="${stsCreds.session_token}"`
    : '';

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-ink3" />
          <span>{t('credentials.sts_title', undefined, locale)}</span>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <form onSubmit={handleIssueSts} className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <Select
            value={stsScope}
            onValueChange={(v) => setStsScope(v as 'all' | 's3' | 'dynamodb')}
          >
            <SelectTrigger aria-label={t('credentials.sts_scope_aria', undefined, locale)}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">S3 + DynamoDB</SelectItem>
              <SelectItem value="s3">{t('credentials.s3_only', undefined, locale)}</SelectItem>
              <SelectItem value="dynamodb">{t('credentials.dynamodb_table', undefined, locale)}</SelectItem>
            </SelectContent>
          </Select>

          <Select value={stsDuration} onValueChange={setStsDuration}>
            <SelectTrigger aria-label={t('credentials.sts_duration_aria', undefined, locale)}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="900">{t('credentials.dur_15m', undefined, locale)}</SelectItem>
              <SelectItem value="3600">{t('credentials.dur_1h', undefined, locale)}</SelectItem>
              <SelectItem value="14400">{t('credentials.dur_4h', undefined, locale)}</SelectItem>
              <SelectItem value="43200">{t('credentials.dur_12h', undefined, locale)}</SelectItem>
            </SelectContent>
          </Select>

          <Button type="submit" variant="primary" loading={stsBusy}>
            {t('user.issue_sts', undefined, locale)}
          </Button>
        </form>

        <Input
          value={stsSessionName}
          onChange={(e) => setStsSessionName(e.target.value)}
          aria-label={t('credentials.session_name_ph', undefined, locale)}
          placeholder={t('credentials.session_name_ph', undefined, locale)}
          className="font-code text-sm"
        />

        {stsCreds && (
          <div className="space-y-2 rounded-lg border border-line bg-bg p-3 text-sm">
            <div className="flex items-center justify-between">
              <span className="font-medium text-ink">{t('credentials.issued', undefined, locale)}</span>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() =>
                  void copy(stsExportSnippet, {
                    onSuccess: () => toast(t('credentials.export_copied', undefined, locale), 'success'),
                  })
                }
                icon={Copy}
              >
                {t('credentials.copy_env', undefined, locale)}
              </Button>
            </div>
            <div className="space-y-1 font-code text-xs">
              <div className="truncate">AccessKeyId: {stsCreds.access_key_id}</div>
              <div className="truncate">SecretAccessKey: {stsCreds.secret_access_key}</div>
              <div className="truncate">SessionToken: {stsCreds.session_token}</div>
              <div className="text-ink3">
                {t('credentials.expires', undefined, locale)}{' '}
                {typeof stsCreds.expiration === 'number'
                  ? utcTimestamp(stsCreds.expiration * 1000)
                  : stsCreds.expiration}
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
