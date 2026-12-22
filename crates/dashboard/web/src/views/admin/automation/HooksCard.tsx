import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { t } from '@/lib/i18n';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { RowActions } from '@/components/shared/RowActions';
import * as React from 'react';
import { Play, Plus, Trash2 } from 'lucide-react';
import { HookCreateSheet } from '@/components/admin/HookCreateSheet';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ApiError, deleteHook, testHook, upsertHook } from '@/lib/api';
import type { HookConfig } from '@/lib/types';

export interface HooksCardProps {
  hooks: HookConfig[];
  csrfToken: string;
  onHooksChange: React.Dispatch<React.SetStateAction<HookConfig[]>>;
  onReload: () => Promise<void>;
}

export function HooksCard({ hooks, csrfToken, onHooksChange, onReload }: HooksCardProps) {
  const { toast } = useToast();
  const [hookSheetOpen, setHookSheetOpen] = React.useState(false);
  const [busyHookId, setBusyHookId] = React.useState<string | null>(null);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);

  async function handleToggleHook(hook: HookConfig, nextEnabled: boolean) {
    setBusyHookId(hook.id);
    try {
      await upsertHook(
        {
          id: hook.id,
          name: hook.name,
          preset: hook.preset,
          url: hook.url,
          enabled: nextEnabled,
          dedup_window_secs: hook.dedup_window_secs,
          filter: hook.filter,
        },
        csrfToken,
      );
      onHooksChange((prev) =>
        prev.map((h) => (h.id === hook.id ? { ...h, enabled: nextEnabled } : h)),
      );
      toast(
        t(nextEnabled ? 'hooks.toast_enabled' : 'hooks.toast_disabled', { name: hook.name }),
        'success',
      );
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('hooks.toast_toggle_failed_status', { status: err.status })
          : t('hooks.toast_toggle_failed'),
        'error',
      );
    } finally {
      setBusyHookId(null);
    }
  }

  async function handleTestHook(hook: HookConfig) {
    setBusyHookId(hook.id);
    try {
      const res = await testHook({ hook_id: hook.id }, csrfToken);
      toast(
        res.ok
          ? t('hooks.toast_test_delivered', { name: hook.name })
          : t('hooks.toast_test_queued', { name: hook.name }),
        res.ok ? 'success' : 'warning',
      );
      await onReload();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('hooks.toast_test_failed_status', { status: err.status })
          : t('hooks.toast_test_failed'),
        'error',
      );
    } finally {
      setBusyHookId(null);
    }
  }

  async function handleDeleteHook(hook: HookConfig) {
    setBusyHookId(hook.id);
    try {
      await deleteHook(hook.id, csrfToken);
      toast(t('hooks.toast_deleted', { name: hook.name }), 'success');
      await onReload();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('common.delete_failed_status', { status: err.status })
          : t('common.delete_failed'),
        'error',
      );
    } finally {
      setBusyHookId(null);
    }
  }

  const paged = paginateSlice(hooks, page, pageSize);

  return (
    <>
      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>{t('hooks.card_title')}</CardTitle>
          <Button size="sm" variant="primary" onClick={() => setHookSheetOpen(true)} icon={Plus}>
            {t('hooks.add_hook')}
          </Button>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('hooks.col_name')}</TableHead>
                <TableHead>{t('hooks.col_preset')}</TableHead>
                <TableHead>{t('hooks.col_url')}</TableHead>
                <TableHead>{t('hooks.col_min_severity')}</TableHead>
                <TableHead>{t('hooks.enabled')}</TableHead>
                <TableHead className="text-right">{t('common.actions')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.length === 0 ? (
                <TableEmptyRow colSpan={6} message={t('empty.hooks')} />
              ) : (
                paged.rows.map((h) => (
                  <TableRow key={h.id}>
                    <TableCell>
                      <div className="font-medium text-ink">{h.name}</div>
                      <div className="font-code text-2xs text-muted">{h.id}</div>
                    </TableCell>
                    <TableCell className="font-code text-xs">{h.preset}</TableCell>
                    <TableCell className="max-w-xs truncate font-code text-xs">
                      {h.url}
                    </TableCell>
                    <TableCell>
                      <StatusLabel state={h.filter?.min_severity || 'info'} />
                    </TableCell>
                    <TableCell>
                      <Switch
                        checked={h.enabled}
                        disabled={busyHookId === h.id}
                        onCheckedChange={(checked) => void handleToggleHook(h, checked)}
                        aria-label={t('hooks.toggle_label', { name: h.name })}
                      />
                    </TableCell>
                    <TableCell className="text-right">
                      <ActionConfirmation
                        action="hook"
                        params={{ name: h.name, id: h.id }}
                        disabled={busyHookId === h.id}
                        onConfirm={() => void handleDeleteHook(h)}
                      >
                        {(ask) => (
                          <RowActions
                            rowLabel={h.name}
                            inline={[
                              {
                                label: t('op.test'),
                                icon: Play,
                                disabled: busyHookId === h.id,
                                onClick: () => void handleTestHook(h),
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
          <PaginationBar
            total={hooks.length}
            page={paged.window.page}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            ariaLabel={t('hooks.pagination')}
          />
        </div>
      </Card>

      <HookCreateSheet
        open={hookSheetOpen}
        onOpenChange={setHookSheetOpen}
        csrfToken={csrfToken}
        onSaved={() => void onReload()}
      />
    </>
  );
}
