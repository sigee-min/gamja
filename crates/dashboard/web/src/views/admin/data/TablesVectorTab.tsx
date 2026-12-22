import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { t } from '@/lib/i18n';
import { RowActions } from '@/components/shared/RowActions';
import * as React from 'react';
import { Search, Shrink, Split } from 'lucide-react';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { byteText, compact, number } from '@/lib/format';
import type { ClusterSnapshot, ConsoleAdminOp } from '@/lib/types';

interface TablesVectorTabProps {
  snapshot: ClusterSnapshot;
  onOpenDetail: (target: DetailTarget) => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function TablesVectorTab({
  snapshot,
  onOpenDetail,
  onTriggerAdminOp,
}: TablesVectorTabProps) {
  const [tableQuery, setTableQuery] = React.useState('');
  const [tablePage, setTablePage] = React.useState(1);
  const [tablePageSize, setTablePageSize] = React.useState(5);

  const filteredTables = React.useMemo(() => {
    const q = tableQuery.trim().toLowerCase();
    return snapshot.tables.filter((tbl) => !q || (tbl.name ?? '').toLowerCase().includes(q));
  }, [snapshot.tables, tableQuery]);
  const pagedTables = paginateSlice(filteredTables, tablePage, tablePageSize);
  const tm = snapshot.table_telemetry;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <div className="text-sm text-ink3">{t('data.tables')}</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {number(snapshot.tables.length)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-sm text-ink3">{t('data.vector_segments')}</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {number(tm?.vector_segments)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-sm text-ink3">{t('data.recall_r10')}</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {tm?.vector_recall_ratio != null
                ? `${number(tm.vector_recall_ratio * 100, 1)}%`
                : '-'}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-sm text-ink3">{t('data.cdc_pending')}</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {compact(tm?.cdc_events_pending)}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>{t('data.tables_inventory')}</CardTitle>
          <div className="relative w-56">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink3" />
            <Input
              value={tableQuery}
              onChange={(e) => {
                setTableQuery(e.target.value);
                setTablePage(1);
              }}
              placeholder={t('data.search_tables_placeholder')}
              className="pl-8"
              aria-label={t('data.search_tables')}
            />
          </div>
        </CardHeader>

        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('data.col_table')}</TableHead>
                <TableHead>{t('data.col_primary_key')}</TableHead>
                <TableHead>{t('data.col_partitions')}</TableHead>
                <TableHead>{t('data.col_indexes')}</TableHead>
                <TableHead>{t('data.col_items_size')}</TableHead>
                <TableHead className="text-right">{t('common.action')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedTables.rows.length === 0 ? (
                <TableEmptyRow colSpan={6} message={t('empty.tables')} />
              ) : (
                pagedTables.rows.map((tbl) => (
                  <TableRow
                    key={tbl.table_id}
                    className="cursor-pointer"
                    onClick={() => onOpenDetail({ kind: 'table', table: tbl })}
                  >
                    <TableCell className="font-code font-semibold">{tbl.name}</TableCell>
                    <TableCell className="font-code text-sm">
                      {tbl.partition_key.name} ({tbl.partition_key.kind})
                      {tbl.sort_key ? ` / ${tbl.sort_key.name}` : ''}
                    </TableCell>
                    <TableCell className="tabular-nums">
                      {number(tbl.partition_count)} (e{number(tbl.directory_epoch)})
                    </TableCell>
                    <TableCell className="tabular-nums text-sm">
                      {t('data.index_counts', {
                        vec: tbl.vector_indexes.length,
                        gsi: tbl.gsi_count,
                        payload: tbl.payload_indexes.length,
                      })}
                    </TableCell>
                    <TableCell className="tabular-nums text-sm">
                      {compact(tbl.metrics.item_count)} / {byteText(tbl.metrics.total_bytes)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div
                        className="inline-flex items-center gap-2"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <RowActions
                          rowLabel={tbl.name}
                          menu={[
                            {
                              label: t('op.split'),
                              icon: Split,
                              onClick: () =>
                                onTriggerAdminOp({
                                  action: 'table_split_partition',
                                  table: tbl.name,
                                  partition_id: tbl.partitions[0]?.partition_id ?? 1,
                                  expected_epoch: tbl.directory_epoch,
                                }),
                            },
                            ...(tbl.vector_indexes.length > 0
                              ? [
                                  {
                                    label: t('op.compact'),
                                    icon: Shrink,
                                    onClick: () =>
                                      onTriggerAdminOp({
                                        action: 'table_compact_vectors',
                                        table: tbl.name,
                                        index_name: tbl.vector_indexes[0].name,
                                      }),
                                  },
                                ]
                              : []),
                          ]}
                        />
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={filteredTables.length}
            page={pagedTables.window.page}
            pageSize={tablePageSize}
            onPageChange={setTablePage}
            onPageSizeChange={setTablePageSize}
            ariaLabel={t('data.tables_pagination')}
          />
        </div>
      </Card>
    </div>
  );
}
