import * as React from 'react';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableStateRow } from '@/components/shared/state';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { Resource } from '@/hooks/useResource';
import { formatUsageBytes, formatUsageCount } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Snapshot, StorageSpaceKind } from '@/lib/types';

const KINDS: readonly StorageSpaceKind[] = ['bucket', 'share', 'registry'];

export function SpacesCard({ usage }: { usage: Resource<Snapshot> }) {
  const [kind, setKind] = React.useState<'all' | StorageSpaceKind>('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);

  const { data, error, refreshing, reload } = usage;
  const spaces = React.useMemo(
    () =>
      (data?.storage_usage ?? [])
        .filter((space) => kind === 'all' || space.kind === kind)
        .sort((a, b) => (b.logical_bytes ?? -1) - (a.logical_bytes ?? -1)),
    [data, kind],
  );
  const paged = paginateSlice(spaces, page, pageSize);

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <CardTitle>{t('adminDataView.spaces.title')}</CardTitle>
        <Select
          value={kind}
          onValueChange={(value) => {
            setKind(value as 'all' | StorageSpaceKind);
            setPage(1);
          }}
        >
          <SelectTrigger className="w-44" aria-label={t('adminDataView.spaces.filter')}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('adminDataView.kind.all')}</SelectItem>
            {KINDS.map((value) => (
              <SelectItem key={value} value={value}>
                {t(`adminDataView.kind.${value}`)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </CardHeader>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('adminDataView.spaces.col_name')}</TableHead>
            <TableHead className="text-right">{t('adminDataView.spaces.col_size')}</TableHead>
            <TableHead className="text-right">{t('adminDataView.spaces.col_items')}</TableHead>
            <TableHead>{t('adminDataView.spaces.col_kind')}</TableHead>
            <TableHead>{t('adminDataView.spaces.col_owner')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableStateRow
              colSpan={5}
              subject={t('adminDataView.storage.subject_usage')}
              loading={data === undefined && refreshing}
              error={data === undefined ? error : null}
              emptyMessage={t(
                kind === 'all' ? 'adminDataView.spaces.empty' : 'adminDataView.spaces.empty_kind',
              )}
              onRetry={() => void reload()}
            />
          ) : (
            paged.rows.map((space) => (
              <TableRow key={`${space.kind}-${space.id}`}>
                <TableCell>
                  <div className="font-semibold">
                    <Name row>{space.name}</Name>
                  </div>
                  {space.read_only && (
                    <div className="text-xs text-ink3">{t('adminDataView.spaces.read_only')}</div>
                  )}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {formatUsageBytes(space.logical_bytes, space.truncated)}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {formatUsageCount(space.item_count, space.truncated)}
                </TableCell>
                <TableCell>{t(`adminDataView.kind.${space.kind}`)}</TableCell>
                <TableCell className="wrap-anywhere">{space.owner ?? '-'}</TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
      <PaginationBar
        total={spaces.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel={t('adminDataView.spaces.pages')}
      />
    </Card>
  );
}
