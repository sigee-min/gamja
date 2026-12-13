import * as React from 'react';
import { ChevronRight, Database, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { toastFailure, useToast } from '@/components/shared/notifications';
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
import { IconButton } from '@/components/ui/icon-button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ApiError, deleteUserTable } from '@/lib/api';
import { byteText, compact } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, TableOverviewView } from '@/lib/types';

export interface TableListCardProps {
  tables: TableOverviewView[];
  canCreateTable: boolean;
  loading: boolean;
  loadError: Error | null;
  loadedAt: number | null;
  locale: Locale;
  csrfToken: string;
  selectedTableName: string | null;
  onSelectTableName: (name: string | null) => void;
  onOpenCreate: () => void;
  onRefresh: () => Promise<void>;
}

export function TableListCard({
  tables,
  canCreateTable,
  loading,
  loadError,
  loadedAt,
  locale,
  csrfToken,
  selectedTableName,
  onSelectTableName,
  onOpenCreate,
  onRefresh,
}: TableListCardProps) {
  const { toast } = useToast();
  const [filter, setFilter] = React.useState('');
  const [tablePage, setTablePage] = React.useState(1);
  const [tablePageSize, setTablePageSize] = React.useState(10);
  const [deleteTableTarget, setDeleteTableTarget] = React.useState<TableOverviewView | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function handleDeleteTable() {
    if (!deleteTableTarget || busy) return;
    setBusy(true);
    try {
      await deleteUserTable(deleteTableTarget.name, csrfToken);
      toast(t('tables.deleted', { name: deleteTableTarget.name }, locale), 'success');
      if (selectedTableName === deleteTableTarget.name) {
        onSelectTableName(null);
      }
      setDeleteTableTarget(null);
      await onRefresh();
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('tables.delete_failed_status', { status: err.status }, locale)
          : t('tables.delete_table_failed', undefined, locale),
        err,
      );
    } finally {
      setBusy(false);
    }
  }

  const filtered = tables.filter((tbl) =>
    (tbl.name ?? '').toLowerCase().includes(filter.trim().toLowerCase()),
  );
  const paged = paginateSlice(filtered, tablePage, tablePageSize);

  return (
    <>
      {tables.length > 0 && loadError && (
        <StaleNotice
          error={loadError}
          subject={t('tables.subject', undefined, locale)}
          updatedAt={loadedAt}
          onRetry={() => void onRefresh()}
          retrying={loading}
        />
      )}
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('user.tables', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <Input
                value={filter}
                onChange={(e) => {
                  setFilter(e.target.value);
                  setTablePage(1);
                }}
                placeholder={t('filter.search', undefined, locale)}
                aria-label={t('tables.filter_aria', undefined, locale)}
                className="pl-8 text-xs"
              />
            </div>
            {canCreateTable && (
              <Button variant="primary" size="sm" onClick={onOpenCreate} icon={Plus}>
                {t('tables.new_table', undefined, locale)}
              </Button>
            )}
            <Button variant="secondary" size="sm" onClick={() => void onRefresh()} disabled={loading} icon={RefreshCw}>
              {t('nav.refresh', undefined, locale)}
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('tables.col_table', undefined, locale)}</TableHead>
              <TableHead>{t('tables.col_primary_key', undefined, locale)}</TableHead>
              <TableHead>{t('tables.col_indexes', undefined, locale)}</TableHead>
              <TableHead>{t('tables.col_items_size', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableStateRow
                colSpan={5}
                subject={t('tables.subject', undefined, locale)}
                loading={loading}
                error={tables.length === 0 ? loadError : null}
                emptyMessage={t('tables.empty', undefined, locale)}
                onRetry={() => void onRefresh()}
              />
            ) : (
              paged.rows.map((tbl) => (
                <TableRow key={tbl.name}>
                  <TableCell>
                    <button
                      type="button"
                      onClick={() => onSelectTableName(tbl.name)}
                      className="inline-flex items-center gap-2 font-code text-xs font-medium text-ink hover:underline"
                    >
                      <Database className="h-3.5 w-3.5 text-muted" />
                      <span>{tbl.name}</span>
                      <ChevronRight className="h-3.5 w-3.5 text-muted" />
                    </button>
                  </TableCell>
                  <TableCell className="font-code text-xs">
                    {tbl.partition_key.name} ({tbl.partition_key.kind})
                    {tbl.sort_key ? ` / ${tbl.sort_key.name} (${tbl.sort_key.kind})` : ''}
                  </TableCell>
                  <TableCell className="text-xs tabular-nums text-muted">
                    {t(
                      'tables.index_counts',
                      {
                        dense: tbl.vector_indexes.length,
                        sparse: tbl.sparse_indexes.length,
                        mv: tbl.multi_vector_indexes.length,
                      },
                      locale,
                    )}
                  </TableCell>
                  <TableCell className="text-xs tabular-nums">
                    {compact(tbl.metrics.item_count)} / {byteText(tbl.metrics.total_bytes)}
                  </TableCell>
                  <TableCell className="text-right">
                    <IconButton
                      icon={Trash2}
                      label={t('user.delete', undefined, locale)}
                      aria-label={t('tables.delete_table_aria', { name: tbl.name }, locale)}
                      onClick={() => setDeleteTableTarget(tbl)}
                      className="hover:bg-danger-bg hover:text-danger-strong"
                    />
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={tablePageSize}
          onPageChange={setTablePage}
          onPageSizeChange={setTablePageSize}
          ariaLabel={t('tables.pagination', undefined, locale)}
        />
      </Card>

      <AlertDialog
        open={Boolean(deleteTableTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTableTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('tables.delete_table_title', undefined, locale)}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('tables.delete_table_confirm', { name: deleteTableTarget?.name ?? '' }, locale)}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteTable()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
