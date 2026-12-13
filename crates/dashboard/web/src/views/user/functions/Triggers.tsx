import { t } from '@/lib/i18n';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { EmptyState, ErrorState, ResourceView } from '@/components/shared/state';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { useResource } from '@/hooks/useResource';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import type { UserInventoryState } from '@/hooks/useUserInventory';
import { ApiError, toError } from '@/lib/api/client';
import { targetArn, type FunctionClient, type FunctionRef } from '@/lib/api/functions';
import { Pager, rowStyle, FunctionSelect } from './Controls';

type Props = { api: FunctionClient; fn: FunctionRef; buckets: UserInventoryState['buckets'] };

function Notifications({ api, fn, buckets }: Props) {
  const [bucket, setBucket] = useState('');
  const rules = useResource(
    async ({ signal }) => {
      if (!bucket) return [];
      const arn = targetArn(fn);
      return (await api.notifications(bucket, signal)).filter(
        (rule) => rule.function_arn === arn || rule.function_arn.startsWith(arn + ':'),
      );
    },
    [],
    { key: bucket },
  );
  return (
    <>
      <label className="flex flex-wrap items-center gap-2 text-xs">
        {t('functions.notifications')}
        <FunctionSelect
          label={t('functions.bucket')}
          value={bucket}
          onChange={setBucket}
          options={[
            { value: '', label: t('functions.choose_bucket') },
            ...buckets.items.map((value) => ({ value, label: value })),
          ]}
        />
        <span className="text-muted">{t('functions.manage')}</span>
      </label>
      {buckets.error && <ErrorState error={buckets.error} subject={t('nav.buckets')} />}
      {bucket && (
        <ResourceView
          resource={rules}
          subject={t('functions.notifications')}
          isEmpty={(rows) => !rows.length}
          empty={{ title: t('functions.no_notifications') }}
        >
          {(rows) =>
            rows.map((rule, i) => (
              <div key={i} className={rowStyle}>
                <strong>{bucket}</strong>
                {rule.id} · {rule.events.join(', ')}
                {rule.prefix && <span>{t('functions.prefix', { value: rule.prefix })}</span>}
                {rule.suffix && <span>{t('functions.suffix', { value: rule.suffix })}</span>}
              </div>
            ))
          }
        </ResourceView>
      )}
    </>
  );
}

export function Triggers({ api, fn, buckets }: Props) {
  const [page, go] = useState<string>();
  const [schedule, setSchedule] = useState(true);
  const [busy, setBusy] = useState(false);
  const { toast } = useToast();
  const mutation = useLatestRequest();
  const list = useResource(({ signal }) => api.mappings(fn.FunctionName, page, signal), [], {
    key: page,
  });
  function change(work: () => Promise<unknown>) {
    setBusy(true);
    void mutation.run(
      work,
      () => {
        toast(t('functions.updated'), 'success');
        if (page) go(undefined);
        else void list.reload();
      },
      (error) => {
        const detail =
          error instanceof ApiError && error.code ? error.code : toError(error).message;
        toastFailure(toast, t('functions.failed', { detail }), error);
      },
      () => setBusy(false),
    );
  }
  return (
    <div className="space-y-3">
      <form
        className="flex flex-wrap items-end gap-2 rounded-lg border border-line bg-soft p-3 text-xs"
        onSubmit={(e) => {
          e.preventDefault();
          const fields = new FormData(e.currentTarget);
          change(() =>
            api.create({
              FunctionName: fn.FunctionName,
              EventSourceArn: String(fields.get('arn')),
              ...(schedule
                ? {
                    ScheduleExpression: String(fields.get('expression')),
                    ScheduleExpressionTimezone: String(fields.get('zone')) || undefined,
                  }
                : {}),
            }),
          );
        }}
      >
        <FunctionSelect
          label={t('functions.source')}
          value={schedule ? 'schedule' : 'sqs'}
          onChange={(value) => setSchedule(value === 'schedule')}
          options={[
            { value: 'schedule', label: t('functions.schedule') },
            { value: 'sqs', label: 'SQS' },
          ]}
        />
        <label className="min-w-0 grow">
          {t('functions.arn')}
          <Input
            key={String(schedule)}
            name="arn"
            required
            placeholder={
              schedule
                ? 'arn:gamja:scheduler:region:account:schedule/name'
                : 'arn:aws:sqs:region:account:queue'
            }
          />
        </label>
        {schedule && (
          <>
            <label>
              {t('functions.expression')}
              <Input name="expression" required placeholder="rate(1 minute)" />
            </label>
            <label>
              {t('functions.zone')}
              <Input name="zone" placeholder="UTC" />
            </label>
          </>
        )}
        <Button type="submit" variant="primary" loading={busy}>
          {t('functions.create')}
        </Button>
      </form>
      <ResourceView resource={list} subject={t('functions.triggers')}>
        {({ EventSourceMappings: rows, NextMarker }) => (
          <>
            {!rows.length && <EmptyState title={t('functions.no_mappings')} />}
            {rows.map((row) => {
              const enabled = row.State === 'Enabled';
              return (
                <div key={row.UUID} className={rowStyle}>
                  <span className="grow break-all font-code">{row.EventSourceArn}</span>
                  {row.ScheduleExpression} {row.ScheduleExpressionTimezone}
                  <strong>{row.State}</strong>
                  {row.LastProcessingResult}
                  <Button
                    size="sm"
                    disabled={busy}
                    onClick={() =>
                      change(() => api.change(enabled ? 'disable' : 'enable', row.UUID))
                    }
                  >
                    {enabled ? t('functions.disable') : t('functions.enable')}
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={busy}
                    onClick={() => {
                      if (window.confirm(t('functions.confirm', { arn: row.EventSourceArn })))
                        change(() => api.change('delete', row.UUID));
                    }}
                  >
                    {t('user.delete')}
                  </Button>
                </div>
              );
            })}
            {!busy && <Pager page={page} next={NextMarker} go={go} />}
          </>
        )}
      </ResourceView>
      <Notifications api={api} fn={fn} buckets={buckets} />
    </div>
  );
}
