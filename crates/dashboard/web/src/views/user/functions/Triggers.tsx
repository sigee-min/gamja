import { t } from '@/lib/i18n';
import { useState } from 'react';
import { StatusLabel } from '@/components/shared/StatusLabel';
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
import { FormField } from '@/components/shared/FormField';
import { Name } from '@/components/shared/Name';
import { Button } from '@/components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Input } from '@/components/ui/input';
import { EmptyState, ErrorState, ResourceView } from '@/components/shared/state';
import { type Operation, useNotifications } from '@/components/shared/notifications';
import { useResource } from '@/hooks/useResource';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import type { UserInventoryState } from '@/hooks/useUserInventory';
import type { FunctionClient, FunctionRef } from '@/lib/api/functions';
import { FunctionSelect, Pager } from './Controls';

type Props = { api: FunctionClient; fn: FunctionRef; buckets: UserInventoryState['buckets'] };

function Notifications({ api, fn, buckets }: Props) {
  const [bucket, setBucket] = useState('');
  const rules = useResource(
    async ({ signal }) => {
      if (!bucket) return [];
      return (await api.notifications(bucket, signal)).filter(
        (rule) => rule.catalog_arn === fn.FunctionArn,
      );
    },
    [],
    { key: bucket },
  );
  return (
    <section className="space-y-3 rounded-lg border border-line bg-card py-4 *:mx-4">
      <h2 className="text-base font-semibold">{t('functions.notifications')}</h2>
      <div className="flex flex-wrap items-center gap-3">
        <FunctionSelect
          label={t('functions.bucket')}
          value={bucket}
          onChange={setBucket}
          options={[
            { value: '', label: t('functions.choose_bucket') },
            ...buckets.items.map((value) => ({ value, label: value })),
          ]}
        />
        <span className="text-ink2">{t('functions.manage')}</span>
      </div>
      {buckets.error && <ErrorState error={buckets.error} subject={t('usage.buckets_logical')} />}
      {bucket && (
        <ResourceView
          resource={rules}
          subject={t('functions.notifications')}
          isEmpty={(rows) => !rows.length}
          empty={{ title: t('functions.no_notifications') }}
        >
          {(rows) => (
            <Table aria-label={t('functions.notifications')}>
              <TableHeader>
                <TableRow>
                  {['userView.events', 'userView.object_filter', 'functions.function'].map((h) => (
                    <TableHead key={h}>{t(h)}</TableHead>
                  ))}
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((rule, i) => (
                  <TableRow key={i}>
                    <TableCell className="font-code wrap-anywhere">
                      {rule.events.join(', ')}
                      {rule.id && <span className="block text-xs text-ink3">{rule.id}</span>}
                    </TableCell>
                    <TableCell className="wrap-anywhere">
                      {[
                        rule.prefix && t('functions.prefix', { value: rule.prefix }),
                        rule.suffix && t('functions.suffix', { value: rule.suffix }),
                      ]
                        .filter(Boolean)
                        .join(' · ') || t('userView.all_objects')}
                    </TableCell>
                    <TableCell className="*:wrap-anywhere!">
                      <Name>{rule.function_arn}</Name>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </ResourceView>
      )}
    </section>
  );
}

export function Triggers({ api, fn, buckets }: Props) {
  const [page, go] = useState<string>();
  const [schedule, setSchedule] = useState(true);
  const [busy, setBusy] = useState(false);
  const [deleting, setDeleting] = useState<{ UUID: string; EventSourceArn: string }>();
  const { done, failed } = useNotifications();
  const mutation = useLatestRequest();
  const list = useResource(({ signal }) => api.mappings(fn.FunctionName, page, signal), [], {
    key: page,
  });
  function change(operation: Operation, work: () => Promise<unknown>) {
    setBusy(true);
    void mutation.run(
      work,
      () => {
        done(operation);
        if (page) go(undefined);
        else void list.reload();
      },
      (error) => failed(operation, error),
      () => setBusy(false),
    );
  }
  return (
    <div className="space-y-3">
      <ResourceView resource={list} subject={t('functions.triggers')}>
        {({ EventSourceMappings: rows }) =>
          !rows.length ? (
            <EmptyState title={t('functions.no_mappings')} description={t('userView.no_mappings_hint')} />
          ) : (
            <div className="overflow-hidden rounded-lg border border-line bg-card">
              <Table aria-label={t('functions.triggers')}>
                <TableHeader>
                  <TableRow>
                    {['userView.source', 'common.status', 'functions.schedule', 'userView.last_result'].map((h) => (
                      <TableHead key={h}>{t(h)}</TableHead>
                    ))}
                    <TableHead className="text-right">{t('common.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((row) => {
                    const enabled = row.State === 'Enabled';
                    return (
                      <TableRow key={row.UUID}>
                        <TableCell className="*:wrap-anywhere!">
                          <Name>{row.EventSourceArn}</Name>
                        </TableCell>
                        <TableCell>
                          <StatusLabel
                            state={{ Enabled: 'ok', Disabled: 'disabled' }[row.State] ?? 'info'}
                            label={t(`userView.trigger_${row.State}`, row.State)}
                          />
                        </TableCell>
                        <TableCell>
                          {[row.ScheduleExpression, row.ScheduleExpressionTimezone].filter(Boolean).join(' ') || '-'}
                        </TableCell>
                        <TableCell className={/^PROBLEM/.test(row.LastProcessingResult ?? '') ? 'font-semibold text-warn wrap-anywhere' : 'wrap-anywhere'}>
                          {row.LastProcessingResult || '-'}
                        </TableCell>
                        <TableCell>
                          <div className="flex justify-end gap-2">
                            <Button
                              size="sm"
                              disabled={busy}
                              onClick={() =>
                                change(
                                  {
                                    action: t(`functions.${enabled ? 'disable' : 'enable'}`),
                                    target: row.EventSourceArn,
                                  },
                                  () => api.change(enabled ? 'disable' : 'enable', row.UUID),
                                )
                              }
                            >
                              {enabled ? t('functions.disable') : t('functions.enable')}
                            </Button>
                            <Button
                              size="sm"
                              className="border-bad text-bad hover:bg-bad-soft"
                              disabled={busy}
                              onClick={() => setDeleting(row)}
                            >
                              {t('user.delete')}
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )
        }
      </ResourceView>
      {!busy && <Pager page={page} next={list.data?.NextMarker} go={go} />}
      <form
        className="space-y-3 rounded-lg border border-line bg-card p-4"
        onSubmit={(e) => {
          e.preventDefault();
          const fields = new FormData(e.currentTarget);
          change({ action: t('functions.create'), target: String(fields.get('arn')) }, () =>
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
        <h2 className="text-base font-semibold">{t('userView.add_trigger')}</h2>
        <FunctionSelect
          label={t('functions.source')}
          value={schedule ? 'schedule' : 'sqs'}
          onChange={(value) => setSchedule(value === 'schedule')}
          options={[
            { value: 'schedule', label: t('functions.schedule') },
            { value: 'sqs', label: 'SQS' },
          ]}
        />
        <FormField label={t('functions.arn')}>
          {(field) => (
            <Input
              {...field}
              key={String(schedule)}
              name="arn"
              required
              placeholder={
                schedule
                  ? 'arn:gamja:scheduler:region:account:schedule/name'
                  : 'arn:aws:sqs:region:account:queue'
              }
            />
          )}
        </FormField>
        {schedule && (
          <div className="grid gap-3 sm:grid-cols-2">
            <FormField label={t('functions.expression')}>
              {(field) => <Input {...field} name="expression" required placeholder="rate(1 minute)" />}
            </FormField>
            <FormField label={t('functions.zone')}>
              {(field) => <Input {...field} name="zone" placeholder="UTC" />}
            </FormField>
          </div>
        )}
        <Button type="submit" variant="primary" loading={busy}>
          {t('functions.create')}
        </Button>
      </form>
      <Notifications api={api} fn={fn} buckets={buckets} />
      <AlertDialog
        open={!!deleting}
        onOpenChange={(open) => {
          if (!open) setDeleting(undefined);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('userView.delete_trigger_title')}</AlertDialogTitle>
            <AlertDialogDescription className="wrap-anywhere">
              {t('userView.delete_trigger_body', { arn: deleting?.EventSourceArn ?? '', name: fn.FunctionName })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="danger"
              onClick={() => {
                if (!deleting) return;
                change(
                  { action: t('userView.delete_trigger'), target: deleting.EventSourceArn },
                  () => api.change('delete', deleting.UUID),
                );
              }}
            >
              {t('userView.delete_trigger')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
