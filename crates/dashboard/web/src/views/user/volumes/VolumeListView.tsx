import * as React from 'react';
import { RefreshCw } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { Resource } from '@/hooks/useResource';
import { byteText, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, UserVolume } from '@/lib/types';
import { MountState } from './MountState';

export interface VolumeListViewProps {
  volumes: Resource<UserVolume[]>;
  locale: Locale;
  onSelectVolumeId: (id: string) => void;
}

export function VolumeListView({
  volumes,
  locale,
  onSelectVolumeId,
}: VolumeListViewProps) {
  const [filter, setFilter] = React.useState('');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);

  const hasData = volumes.data !== undefined;
  const volumeList = volumes.data ?? [];

  const filtered = volumeList.filter((v) =>
    `${v.id ?? ''} ${v.pvc_name ?? ''} ${v.tier ?? ''} ${v.mount_state ?? ''}`
      .toLowerCase()
      .includes(filter.trim().toLowerCase()),
  );
  const paged = paginateSlice(filtered, page, pageSize);

  const mountedCount = volumeList.filter((v) => {
    const state = (v.mount_state ?? '').toLowerCase();
    return state === 'mounted' || state === 'attached';
  }).length;
  const subject = t('user.volumes', undefined, locale);

  return (
    <div className="space-y-4">
      {hasData && volumes.error && (
        <StaleNotice
          error={volumes.error}
          subject={subject}
          updatedAt={volumes.updatedAt}
          onRetry={() => void volumes.reload()}
          retrying={volumes.refreshing}
        />
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value);
            setPage(1);
          }}
          placeholder={t('volumes.filter_aria', undefined, locale)}
          aria-label={t('volumes.filter_aria', undefined, locale)}
          className="max-w-72"
        />
        {hasData && (
          <p className="text-sm text-ink2 tabular-nums">
            {t(
              'userView.volumes_summary',
              {
                count: number(volumeList.length),
                size: byteText(volumeList.reduce((sum, v) => sum + (v.capacity_bytes || 0), 0)),
                mounted: number(mountedCount),
              },
              locale,
            )}
          </p>
        )}
        <Button
          className="ml-auto"
          onClick={() => void volumes.reload()}
          disabled={volumes.refreshing}
          icon={RefreshCw}
        >
          {t('nav.refresh', undefined, locale)}
        </Button>
      </div>

      <Card className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('volumes.col_volume_pvc', undefined, locale)}</TableHead>
              <TableHead>{t('volumes.mount_state', undefined, locale)}</TableHead>
              <TableHead>{t('volumes.capacity', undefined, locale)}</TableHead>
              <TableHead>{t('volumes.col_node', undefined, locale)}</TableHead>
              <TableHead>{t('volumes.tier', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableStateRow
                colSpan={5}
                subject={subject}
                loading={hasData ? false : volumes.refreshing}
                error={hasData ? null : volumes.error}
                emptyMessage={t(volumeList.length ? 'userView.no_match_name' : 'empty.volumes', undefined, locale)}
                onRetry={() => void volumes.reload()}
              />
            ) : (
              paged.rows.map((vol) => (
                <TableRow key={vol.id}>
                  <TableCell className="max-w-96">
                    <button
                      type="button"
                      onClick={() => onSelectVolumeId(vol.id)}
                      className="font-code font-medium text-accent underline wrap-anywhere"
                    >
                      {vol.pvc_name || vol.id}
                    </button>
                    {vol.namespace && <span className="block text-xs text-ink3">{vol.namespace}</span>}
                  </TableCell>
                  <TableCell>
                    <MountState state={vol.mount_state} />
                  </TableCell>
                  <TableCell className="tabular-nums">{byteText(vol.capacity_bytes)}</TableCell>
                  <TableCell className="font-code text-ink2">{vol.attached_node || '-'}</TableCell>
                  <TableCell className="text-ink2">{vol.tier || '-'}</TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('volumes.pagination', undefined, locale)}
        />
      </Card>
    </div>
  );
}
