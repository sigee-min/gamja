import * as React from 'react';
import { Play, Plus, Trash2 } from 'lucide-react';
import { HookCreateSheet, type HookFields } from '@/components/shared/HookCreateSheet';
import { useHookActions, type HookActionApi } from '@/components/shared/useHookActions';
import { agoText } from '@/components/admin/shield/PlainValues';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { hookFailureReason } from '@/components/shared/HookDlqTable';
import { PaginationBar, useSlicePagination } from '@/components/shared/PaginationBar';
import { RowActions } from '@/components/shared/RowActions';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { StaleNotice } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { Resource } from '@/hooks/useResource';
import { deleteHook, testHook, upsertHook } from '@/lib/api';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { HookConfig, HookDlqEntry, HookPreset } from '@/lib/types';
import { groupFailures, type HookFailures } from './DlqTab';

export const PRESET_NAMES: Record<HookPreset, string> = {
  webhook: 'Webhook',
  slack: 'Slack',
  discord: 'Discord',
  teams: 'Teams',
  pager_duty: 'PagerDuty',
  opsgenie: 'Opsgenie',
};

const PRESET_OPTIONS = Object.entries({ ...PRESET_NAMES, webhook: 'Webhook (HMAC)' });

const ADMIN_HOOK_API: HookActionApi = {
  upsert: upsertHook,
  test: testHook,
  remove: deleteHook,
};

export type FailedDeliveries = Resource<{
  entries: HookDlqEntry[];
  next_cursor?: string | null;
}>;

interface TestResult {
  /** Why the test did not arrive; `null` when it did. */
  failure: string | null;
  at: number;
}

export interface HooksCardProps {
  hooks: HookConfig[];
  failed: FailedDeliveries;
  csrfToken: string;
  onHooksChange: React.Dispatch<React.SetStateAction<HookConfig[]>>;
  onReload: () => Promise<void>;
}

/** What the console knows about deliveries to one webhook, the bad news first. */
function DeliveryState({
  enabled,
  failures,
  failed,
  test,
}: {
  enabled: boolean;
  failures: HookFailures | undefined;
  failed: FailedDeliveries;
  test: TestResult | undefined;
}) {
  const partial = !!failed.data?.next_cursor;
  let state = 'ok';
  let label = t('deliverySecurity.none_waiting');
  if (failures) {
    state = 'failed';
    label = t(`deliverySecurity.${partial ? 'waiting_partial' : 'waiting'}`, {
      n: number(failures.count),
    });
  } else if (test?.failure) {
    state = 'failed';
    label = t('deliverySecurity.test_did_not_arrive');
  } else if (!enabled) {
    state = 'disabled';
    label = t('deliverySecurity.hook_off');
  } else if (failed.data === undefined || failed.error || partial) {
    state = 'unknown';
    label = t(`deliverySecurity.${failed.status === 'loading' ? 'checking' : 'not_checked'}`);
  }
  const reason = failures && hookFailureReason(failures.latest.last_error);
  return (
    <div className="space-y-0.5 wrap-anywhere">
      <StatusLabel state={state} label={label} />
      {reason && (
        <div>
          {reason}
          {failures.latest.failed_at_ms && (
            <span className="text-ink3"> {agoText(failures.latest.failed_at_ms)}</span>
          )}
        </div>
      )}
      {failures && !enabled && (
        <div className="text-ink3">{t('deliverySecurity.hook_off')}</div>
      )}
      {test && (
        <div className="text-ink2">
          {test.failure
            ? t('deliverySecurity.test_failed', { reason: test.failure })
            : t('deliverySecurity.test_arrived', { ago: agoText(test.at) })}
        </div>
      )}
    </div>
  );
}

function eventsText(filter: HookConfig['filter'] | undefined): string {
  const severity = t(`deliverySecurity.sends_${filter?.min_severity ?? 'info'}`);
  const types = filter?.event_types ?? [];
  if (types.length === 0) return severity;
  const which =
    types.length === 1 ? types[0] : t('deliverySecurity.sends_types', { n: types.length });
  return `${severity}, ${which}`;
}

function NewHookFields({ draft, patch, input, hooks }: HookFields & { hooks: HookConfig[] }) {
  const choice = (labelKey: string, key: 'preset' | 'severity', options: string[][]) => (
    <div className="space-y-2">
      <label id={`hook-sheet-${key}`} className="block text-sm font-medium text-ink">{t(labelKey)}</label>
      <Select value={draft[key]} onValueChange={(v) => patch({ [key]: v })}>
        <SelectTrigger aria-labelledby={`hook-sheet-${key}`}><SelectValue /></SelectTrigger>
        <SelectContent>{options.map(([v, label]) => <SelectItem key={v} value={v}>{label}</SelectItem>)}</SelectContent>
      </Select>
    </div>
  );
  return (
    <>
      {input('deliverySecurity.hook_name', 'name', { required: true, maxLength: 128, placeholder: 'Ops alerts' })}
      {input('deliverySecurity.hook_id', 'id', { required: true, maxLength: 128, placeholder: 'ops-alerts', className: 'font-code' })}
      {hooks.some((hook) => hook.id === draft.id.trim()) && (
        <p role="alert" className="text-sm font-medium text-warn">{t('deliverySecurity.hook_id_taken')}</p>
      )}
      {choice('deliverySecurity.receiver', 'preset', PRESET_OPTIONS)}
      {input('hooks.destination_url', 'url', { type: 'url', required: true, maxLength: 2048, placeholder: 'https://hooks.example.com/services/...', className: 'font-code' })}
      {input('deliverySecurity.hook_secret', 'secret', { type: 'password', autoComplete: 'new-password', maxLength: 1024 }, 'deliverySecurity.hook_secret_hint')}
      {choice('deliverySecurity.sends', 'severity', ['info', 'warning', 'critical'].map((s) => [s, t(`deliverySecurity.sends_${s}`)]))}
      {input('deliverySecurity.hook_events', 'eventFilter', { placeholder: 'io.gamja.node.fenced, io.gamja.scrub.mismatch', className: 'font-code' }, 'deliverySecurity.hook_events_hint')}
      {input('deliverySecurity.hook_dedup', 'dedupSecs', { type: 'number', min: 0, max: 86400, className: 'tabular-nums' }, 'deliverySecurity.hook_dedup_hint')}
      <div className="flex items-center justify-between gap-3">
        <span className="text-sm font-medium text-ink">{t('deliverySecurity.hook_on')}</span>
        <Switch checked={draft.enabled} onCheckedChange={(enabled) => patch({ enabled })} aria-label={t('deliverySecurity.hook_on')} />
      </div>
    </>
  );
}

export function HooksCard({ hooks, failed, csrfToken, onHooksChange, onReload }: HooksCardProps) {
  const [hookSheetOpen, setHookSheetOpen] = React.useState(false);
  const [tests, setTests] = React.useState<Record<string, TestResult>>({});

  const { busyHookId, saveHook, toggleHook, testHook: runTestHook, deleteHook: runDeleteHook } = useHookActions({
    api: ADMIN_HOOK_API,
    csrfToken,
    saveActionLabel: t('deliverySecurity.save_hook'),
    onUpdateHooks: onHooksChange,
    onReload,
    awaitReloadOnSave: false,
    onTestResult: (hookId, failure) =>
      setTests((prev) => ({ ...prev, [hookId]: { failure, at: Date.now() } })),
  });

  const failures = new Map(
    groupFailures(failed.data?.entries ?? []).map((group) => [group.hookId, group]),
  );
  const failing = (hook: HookConfig) => failures.has(hook.id) || !!tests[hook.id]?.failure;
  const failingCount = hooks.filter(failing).length;
  const known = failed.data !== undefined && !failed.error && !failed.data.next_cursor;
  const paged = useSlicePagination(
    [...hooks].sort((a, b) => Number(failing(b)) - Number(failing(a))),
    5,
  );

  let title = t(`deliverySecurity.${known ? 'hooks_quiet' : 'hooks_count'}`, {
    n: number(hooks.length),
  });
  if (hooks.length === 0) title = t('deliverySecurity.hooks_none_title');
  else if (failingCount > 0) {
    title = t('deliverySecurity.hooks_failing', {
      n: number(failingCount),
      total: number(hooks.length),
    });
  }

  return (
    <>
      {failed.error && (
        <StaleNotice
          error={failed.error}
          subject={t('nav.dlq')}
          updatedAt={failed.updatedAt}
          onRetry={() => void failed.reload()}
          retrying={failed.refreshing}
        />
      )}
      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>{title}</CardTitle>
          <Button size="sm" variant="primary" onClick={() => setHookSheetOpen(true)} icon={Plus}>
            {t('deliverySecurity.add_hook')}
          </Button>
        </CardHeader>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('deliverySecurity.webhook')}</TableHead>
              <TableHead>{t('deliverySecurity.sends_to')}</TableHead>
              <TableHead>{t('deliverySecurity.delivery')}</TableHead>
              <TableHead>{t('deliverySecurity.on')}</TableHead>
              <TableHead className="text-right">{t('common.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={5} message={t('deliverySecurity.hooks_none')} />
            ) : (
              paged.rows.map((h) => (
                <TableRow key={h.id}>
                  <TableCell className="max-w-56 *:wrap-anywhere">
                    <div className="font-medium">{h.name}</div>
                    <div className="font-code text-xs text-ink3">{h.id}</div>
                  </TableCell>
                  <TableCell className="max-w-44 xl:max-w-56">
                    <div>{PRESET_NAMES[h.preset] ?? h.preset}</div>
                    <div className="truncate font-code text-xs text-ink3">{h.url}</div>
                    <div className="text-xs wrap-anywhere text-ink2">{eventsText(h.filter)}</div>
                  </TableCell>
                  <TableCell className="max-w-64 xl:max-w-72">
                    <DeliveryState
                      enabled={h.enabled}
                      failures={failures.get(h.id)}
                      failed={failed}
                      test={tests[h.id]}
                    />
                  </TableCell>
                  <TableCell>
                    <Switch
                      checked={h.enabled}
                      disabled={busyHookId === h.id}
                      onCheckedChange={(checked) => void toggleHook(h, checked)}
                      aria-label={t('deliverySecurity.switch_label', { name: h.name })}
                    />
                  </TableCell>
                  <TableCell className="text-right">
                    <ActionConfirmation
                      action="hook"
                      params={{ name: h.name, id: h.id }}
                      disabled={busyHookId === h.id}
                      onConfirm={() => void runDeleteHook(h)}
                    >
                      {(ask) => (
                        <RowActions
                          rowLabel={h.name}
                          inline={[
                            {
                              label: t('deliverySecurity.send_test'),
                              ariaLabel: t('deliverySecurity.test_label', { name: h.name }),
                              icon: Play,
                              disabled: busyHookId === h.id,
                              onClick: () => void runTestHook(h),
                            },
                          ]}
                          menu={[
                            {
                              label: t('user.delete'),
                              ariaLabel: t('hooks.delete_label', { name: h.name }),
                              icon: Trash2,
                              danger: true,
                              disabled: busyHookId === h.id,
                              onClick: ask,
                            },
                          ]}
                        />
                      )}
                    </ActionConfirmation>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar {...paged.barProps} ariaLabel={t('deliverySecurity.hooks_pagination')} />
        {failures.size > 0 && (
          <p className="border-t border-line px-4 py-3 text-sm">
            <a className="inline-block py-1 text-accent underline phone:py-3" href="#/admin/automation/dlq">
              {t('deliverySecurity.open_failed')}
            </a>
          </p>
        )}
      </Card>

      <HookCreateSheet
        open={hookSheetOpen}
        onOpenChange={setHookSheetOpen}
        onSubmit={saveHook}
        defaults={{ severity: 'warning', eventFilter: '', dedupSecs: '60' }}
        textKeys={{ title: 'deliverySecurity.add_hook', description: 'deliverySecurity.add_hook_desc', submit: 'deliverySecurity.save_hook' }}
        clearsEventFilter
        locksCancel
      >
        {(fields) => <NewHookFields {...fields} hooks={hooks} />}
      </HookCreateSheet>
    </>
  );
}
