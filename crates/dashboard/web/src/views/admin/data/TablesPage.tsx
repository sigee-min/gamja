import * as React from 'react';
import { Search, Shrink, Split } from 'lucide-react';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { RowActions } from '@/components/shared/RowActions';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Button } from '@/components/ui/button';
import { Card, CardHeader } from '@/components/ui/card';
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
import { t } from '@/lib/i18n';
import type { ClusterSnapshot, ConsoleAdminOp, TableOverviewView } from '@/lib/types';

interface TablesPageProps {
  snapshot: ClusterSnapshot;
  onOpenDetail: (target: DetailTarget) => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

/** The indexes a table has, in words; kinds it lacks are left out. */
function indexText(table: TableOverviewView): string {
  const counts = [
    ['vector', table.vector_indexes.length],
    ['multi_vector', table.multi_vector_indexes.length],
    ['text', table.sparse_indexes.length],
    ['filter', table.payload_indexes.length],
    ['secondary', table.gsi_count + table.lsi_count],
  ] as const;
  const present = counts.filter(([, count]) => count > 0);
  if (present.length === 0) return t('adminDataView.tables.no_index');
  return present
    .map(([kind, count]) => t(`adminDataView.tables.index_${kind}`, { n: count }))
    .join(', ');
}

export function TablesPage({ snapshot, onOpenDetail, onTriggerAdminOp }: TablesPageProps) {
  const [query, setQuery] = React.useState('');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);

  const { tables, table_telemetry: telemetry } = snapshot;
  const needle = query.trim().toLowerCase();
  const matches = React.useMemo(
    () => tables.filter((table) => table.name.toLowerCase().includes(needle)),
    [tables, needle],
  );
  const paged = paginateSlice(matches, page, pageSize);

  const search = (value: string) => {
    setQuery(value);
    setPage(1);
  };
  const facts = [
    ['fact_tables', number(tables.length)],
    ['fact_segments', number(telemetry?.vector_segments)],
    [
      'fact_recall',
      telemetry?.vector_recall_ratio == null
        ? null
        : `${number(telemetry.vector_recall_ratio * 100, 1)}%`,
    ],
    [
      'fact_cdc',
      telemetry?.cdc_events_pending == null ? null : number(telemetry.cdc_events_pending),
    ],
  ] as const;

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <dl className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
          {facts.map(([key, value]) => (
            <div key={key} className="flex gap-2">
              <dt className="text-ink3">{t(`adminDataView.tables.${key}`)}</dt>
              <dd className="font-semibold tabular-nums">
                {value ?? t('adminDataView.not_measured')}
              </dd>
            </div>
          ))}
        </dl>
        <div className="relative w-56 phone:w-full">
          <Search
            aria-hidden
            className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-ink3"
          />
          <Input
            type="search"
            value={query}
            onChange={(event) => search(event.target.value)}
            placeholder={t('adminDataView.tables.search')}
            className="pl-9"
            aria-label={t('adminDataView.tables.search')}
          />
        </div>
      </CardHeader>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('adminDataView.tables.col_table')}</TableHead>
            <TableHead className="text-right">{t('adminDataView.tables.col_items')}</TableHead>
            <TableHead className="text-right">{t('adminDataView.tables.col_size')}</TableHead>
            <TableHead className="text-right">{t('adminDataView.tables.col_partitions')}</TableHead>
            <TableHead className="text-right">{t('adminDataView.tables.col_cdc')}</TableHead>
            <TableHead>{t('adminDataView.tables.col_indexes')}</TableHead>
            <TableHead className="text-right">{t('common.actions')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableEmptyRow
              colSpan={7}
              message={
                needle
                  ? t('adminDataView.tables.no_match', { query: query.trim() })
                  : t('adminDataView.tables.empty')
              }
              action={
                needle && (
                  <Button size="sm" onClick={() => search('')}>
                    {t('adminDataView.tables.clear_search')}
                  </Button>
                )
              }
            />
          ) : (
            paged.rows.map((table) => (
              // The name is the keyboard control; its click bubbles to the row, like any other.
              <TableRow
                key={table.table_id}
                className="cursor-pointer"
                onClick={() => onOpenDetail({ kind: 'table', table })}
              >
                <TableCell>
                  <button type="button" className="font-semibold hover:underline">
                    <Name row>{table.name}</Name>
                  </button>
                  <div className="font-code text-xs text-ink3">
                    {table.partition_key.name} ({table.partition_key.kind})
                    {table.sort_key && ` · ${table.sort_key.name} (${table.sort_key.kind})`}
                  </div>
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {compact(table.metrics.item_count)}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {byteText(table.metrics.total_bytes)}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {number(table.partition_count)}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {number(table.metrics.cdc_events_pending)}
                </TableCell>
                <TableCell>{indexText(table)}</TableCell>
                <TableCell onClick={(event) => event.stopPropagation()}>
                  <RowActions
                    rowLabel={table.name}
                    menu={[
                      {
                        label: t('op.split'),
                        icon: Split,
                        onClick: () =>
                          onTriggerAdminOp({
                            action: 'table_split_partition',
                            table: table.name,
                            partition_id: table.partitions[0]?.partition_id ?? 1,
                            expected_epoch: table.directory_epoch,
                          }),
                      },
                      ...(table.vector_indexes.length > 0
                        ? [
                            {
                              label: t('op.compact'),
                              icon: Shrink,
                              onClick: () =>
                                onTriggerAdminOp({
                                  action: 'table_compact_vectors',
                                  table: table.name,
                                  index_name: table.vector_indexes[0].name,
                                }),
                            },
                          ]
                        : []),
                    ]}
                  />
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
      <PaginationBar
        total={matches.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel={t('adminDataView.tables.pages')}
      />
    </Card>
  );
}
