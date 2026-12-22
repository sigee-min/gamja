import { t } from '@/lib/i18n';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { ErrorState } from '@/components/shared/state';
import type { Resource } from '@/hooks/useResource';
import * as React from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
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
import { byteText, number } from '@/lib/format';
import type { ClusterSnapshot, Snapshot } from '@/lib/types';

interface StorageSpacesSectionProps {
  snapshot: ClusterSnapshot;
  nodeSnap: Resource<Snapshot>;
}

export function StorageSpacesSection({
  snapshot,
  nodeSnap,
}: StorageSpacesSectionProps) {
  const [spaceKind, setSpaceKind] = React.useState<'all' | 'bucket' | 'share' | 'registry'>('all');
  const [spacePage, setSpacePage] = React.useState(1);
  const [spacePageSize, setSpacePageSize] = React.useState(5);

  const { data, error, refreshing, reload } = nodeSnap;
  const spaces = data?.storage_usage ?? [];
  const filteredSpaces = React.useMemo(
    () => spaces.filter((sp) => spaceKind === 'all' || sp.kind === spaceKind),
    [spaces, spaceKind],
  );
  const pagedSpaces = paginateSlice(filteredSpaces, spacePage, spacePageSize);
  const usageSummary = data?.storage_usage_summary;
  const tm = snapshot.table_telemetry;

  return (
    <>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-muted">{t('data.s3_buckets')}</div>
            <div className="mt-1 text-base font-semibold tabular-nums">
              {byteText(usageSummary?.bucket_logical_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-muted">{t('data.tables')}</div>
            <div className="mt-1 text-base font-semibold tabular-nums">
              {byteText(tm?.total_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-muted">{t('data.csi_volumes')}</div>
            <div className="mt-1 text-base font-semibold tabular-nums">
              {byteText(data?.volume.committed_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-muted">{t('data.oci_registry')}</div>
            <div className="mt-1 text-base font-semibold tabular-nums">
              {byteText(usageSummary?.registry_logical_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-muted">{t('data.nfs_webdav')}</div>
            <div className="mt-1 text-base font-semibold tabular-nums">
              {byteText(usageSummary?.share_logical_bytes)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="text-xs text-muted">{t('data.total_logical')}</div>
            <div className="mt-1 text-base font-semibold tabular-nums">
              {byteText(usageSummary?.total_logical_bytes)}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>{t('data.spaces_title')}</CardTitle>
          <Select
            value={spaceKind}
            onValueChange={(v) => {
              setSpaceKind(v as 'all' | 'bucket' | 'share' | 'registry');
              setSpacePage(1);
            }}
          >
            <SelectTrigger className="w-[160px]" aria-label={t('data.space_kind_filter')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('data.all_kinds')}</SelectItem>
              <SelectItem value="bucket">{t('data.s3_buckets')}</SelectItem>
              <SelectItem value="share">{t('data.file_shares')}</SelectItem>
              <SelectItem value="registry">{t('data.oci_registry')}</SelectItem>
            </SelectContent>
          </Select>
        </CardHeader>
        {data === undefined && error ? (
          <ErrorState
            error={error}
            subject={t('data.subject_node_spaces')}
            onRetry={() => void reload()}
            retrying={refreshing}
            className="border-0 bg-transparent"
          />
        ) : (
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('data.col_name')}</TableHead>
                  <TableHead>{t('data.col_kind')}</TableHead>
                  <TableHead>{t('data.col_logical')}</TableHead>
                  <TableHead>{t('data.col_stored')}</TableHead>
                  <TableHead>{t('data.col_items')}</TableHead>
                  <TableHead>{t('data.col_mode')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedSpaces.rows.length === 0 ? (
                  <TableEmptyRow
                    colSpan={6}
                    message={t('empty.spaces')}
                    loading={data === undefined}
                  />
                ) : (
                  pagedSpaces.rows.map((sp) => (
                    <TableRow key={`${sp.kind}-${sp.id}`}>
                      <TableCell className="font-code font-medium">{sp.name}</TableCell>
                      <TableCell className="font-code text-xs uppercase">{sp.kind}</TableCell>
                      <TableCell className="tabular-nums">
                        {byteText(sp.logical_bytes)}
                      </TableCell>
                      <TableCell className="tabular-nums">
                        {byteText(sp.stored_bytes)}
                      </TableCell>
                      <TableCell className="tabular-nums">
                        {number(sp.item_count)}
                      </TableCell>
                      <TableCell>
                        <StatusLabel
                          state={sp.read_only ? 'cordoned' : 'active'}
                          label={sp.read_only ? t('data.read_only') : t('data.read_write')}
                        />
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={filteredSpaces.length}
              page={pagedSpaces.window.page}
              pageSize={spacePageSize}
              onPageChange={setSpacePage}
              onPageSizeChange={setSpacePageSize}
              ariaLabel={t('data.spaces_pagination')}
            />
          </div>
        )}
      </Card>
    </>
  );
}
