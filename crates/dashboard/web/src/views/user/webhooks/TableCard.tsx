import { hookRowControls, type HookRowActions } from '@/components/shared/hookRowControls';
import { Name } from '@/components/shared/Name';
import { Plus, RefreshCw } from 'lucide-react';
import { PaginationBar, useSlicePagination } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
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
  rowActions: HookRowActions;
  locale: Locale;
  onAddClick: () => void;
  onRefresh: () => void;
}

export function TableCard({
  hooks,
  rowActions,
  locale,
  onAddClick,
  onRefresh,
}: TableCardProps) {
  const hasData = hooks.data !== undefined;
  const hookList = hooks.data ?? [];
  const pagedHooks = useSlicePagination(hookList, 5);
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
              pagedHooks.rows.map((h) => {
                const controls = hookRowControls('webhook', h, rowActions, locale);
                return (
                  <TableRow key={h.id}>
                    <TableCell>
                      <div className="font-semibold wrap-anywhere">{h.name}</div>
                      <div className="font-code text-xs text-ink3 wrap-anywhere">{h.id}</div>
                    </TableCell>
                    <TableCell>{controls.toggle}</TableCell>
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
                    <TableCell className="text-right">{controls.actions}</TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <PaginationBar
          {...pagedHooks.barProps}
          ariaLabel={t('webhooks.pagination', undefined, locale)}
        />
      </Card>
    </>
  );
}
