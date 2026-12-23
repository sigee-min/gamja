import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { Name } from '@/components/shared/Name';
import { RowActions } from '@/components/shared/RowActions';
import * as React from 'react';
import { Play, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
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
import { t } from '@/lib/i18n';
import type { HookConfig, Locale } from '@/lib/types';

export interface TableCardProps {
  hooks: Resource<HookConfig[]>;
  busyHookId: string | null;
  locale: Locale;
  onAddClick: () => void;
  onRefresh: () => void;
  onToggle: (hook: HookConfig, nextEnabled: boolean) => void;
  onTest: (hook: HookConfig) => void;
  onDelete: (hook: HookConfig) => void;
}

export function TableCard({
  hooks,
  busyHookId,
  locale,
  onAddClick,
  onRefresh,
  onToggle,
  onTest,
  onDelete,
}: TableCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);

  const hasData = hooks.data !== undefined;
  const hookList = hooks.data ?? [];
  const pagedHooks = paginateSlice(hookList, page, pageSize);
  const subject = t('user.webhooks', undefined, locale);

  return (
    <>
      {hasData && hooks.error && (
        <StaleNotice
          error={hooks.error}
          subject={subject}
          updatedAt={hooks.updatedAt}
          onRetry={() => void hooks.reload()}
          retrying={hooks.refreshing}
        />
      )}

      <div className="flex flex-wrap items-center justify-end gap-2">
        <Button onClick={onRefresh} disabled={hooks.refreshing} icon={RefreshCw}>
          {t('nav.refresh', undefined, locale)}
        </Button>
        <Button variant="primary" onClick={onAddClick} icon={Plus}>
          {t('webhooks.add', undefined, locale)}
        </Button>
      </div>
      <Card className="overflow-hidden">

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('user.col_name', undefined, locale)}</TableHead>
              <TableHead>{t('webhooks.enabled', undefined, locale)}</TableHead>
              <TableHead>{t('webhooks.col_events', undefined, locale)}</TableHead>
              <TableHead>{t('userView.sends_to', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedHooks.rows.length === 0 ? (
              <TableStateRow
                colSpan={5}
                subject={subject}
                loading={hasData ? false : hooks.refreshing}
                error={hasData ? null : hooks.error}
                emptyMessage={t('webhooks.empty', undefined, locale)}
                onRetry={() => void hooks.reload()}
              />
            ) : (
              pagedHooks.rows.map((h) => (
                <TableRow key={h.id}>
                  <TableCell>
                    <div className="font-semibold wrap-anywhere">{h.name}</div>
                    <div className="font-code text-xs text-ink3 wrap-anywhere">{h.id}</div>
                  </TableCell>
                  <TableCell>
                    <Switch
                      checked={h.enabled}
                      disabled={busyHookId === h.id}
                      onCheckedChange={(checked) => onToggle(h, checked)}
                      aria-label={t('webhooks.toggle_aria', { name: h.name }, locale)}
                    />
                  </TableCell>
                  <TableCell>
                    {h.filter?.event_types?.length ? (
                      <ul className="flex flex-wrap gap-x-3">
                        {h.filter.event_types.map((event) => (
                          <li key={event}>
                            <Name>{event}</Name>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      t('userView.all_events', undefined, locale)
                    )}
                  </TableCell>
                  <TableCell className="*:wrap-anywhere! max-md:basis-full!">
                    <Name>{h.url}</Name>
                    <div className="text-xs text-ink3 capitalize">
                      {h.preset === 'webhook' ? t('webhooks.preset_webhook', undefined, locale) : h.preset}
                    </div>
                  </TableCell>
                  <TableCell className="text-right">
                    <ActionConfirmation
                      action="webhook"
                      params={{ name: h.name, id: h.id }}
                      disabled={busyHookId === h.id}
                      onConfirm={() => onDelete(h)}
                    >
                      {(ask) => (
                        <RowActions
                          rowLabel={h.name}
                          inline={[
                            {
                              label: t('op.test', undefined, locale),
                              icon: Play,
                              disabled: busyHookId === h.id,
                              onClick: () => onTest(h),
                            },
                          ]}
                          menu={[
                            {
                              label: t('user.delete', undefined, locale),
                              ariaLabel: t('webhooks.delete_aria', { name: h.name }, locale),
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

        <PaginationBar
          total={hookList.length}
          page={pagedHooks.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('webhooks.pagination', undefined, locale)}
        />
      </Card>
    </>
  );
}
