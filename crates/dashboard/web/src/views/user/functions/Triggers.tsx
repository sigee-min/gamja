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
import { Pager, rowStyle, selectStyle } from './Controls';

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
        S3 notifications
        <select
          aria-label="S3 bucket"
          className={selectStyle}
          value={bucket}
          onChange={(e) => setBucket(e.target.value)}
        >
          <option value="">Choose a bucket</option>
          {buckets.items.map((item) => (
            <option key={item}>{item}</option>
          ))}
        </select>
        <span className="text-muted">Manage these rules in S3.</span>
      </label>
      {buckets.error && <ErrorState error={buckets.error} subject="Buckets" />}
      {bucket && (
        <ResourceView
          resource={rules}
          subject="S3 notifications"
          isEmpty={(rows) => !rows.length}
          empty={{ title: 'No notifications for this function in this bucket' }}
        >
          {(rows) =>
            rows.map((rule, i) => (
              <div key={i} className={rowStyle}>
                <strong>{bucket}</strong>
                {rule.id} · {rule.events.join(', ')}
                {rule.prefix && <span>Prefix {rule.prefix}</span>}
                {rule.suffix && <span>Suffix {rule.suffix}</span>}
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
        toast('Trigger updated', 'success');
        if (page) go(undefined);
        else void list.reload();
      },
      (error) => {
        const detail =
          error instanceof ApiError && error.code ? error.code : toError(error).message;
        toastFailure(toast, 'Trigger update failed. ' + detail, error);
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
        <select
          aria-label="Trigger source"
          className={selectStyle}
          onChange={(e) => setSchedule(e.target.value === 'schedule')}
        >
          <option value="schedule">Schedule</option>
          <option value="sqs">SQS</option>
        </select>
        <label className="min-w-0 grow">
          Event source ARN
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
              Schedule expression
              <Input name="expression" required placeholder="rate(1 minute)" />
            </label>
            <label>
              Time zone
              <Input name="zone" placeholder="UTC" />
            </label>
          </>
        )}
        <Button type="submit" variant="primary" loading={busy}>
          Create trigger
        </Button>
      </form>
      <ResourceView resource={list} subject="Triggers">
        {({ EventSourceMappings: rows, NextMarker }) => (
          <>
            {!rows.length && <EmptyState title="No event source mappings on this page" />}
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
                    {enabled ? 'Disable' : 'Enable'}
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={busy}
                    onClick={() => {
                      if (window.confirm('Delete trigger ' + row.EventSourceArn + '?'))
                        change(() => api.change('delete', row.UUID));
                    }}
                  >
                    Delete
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
