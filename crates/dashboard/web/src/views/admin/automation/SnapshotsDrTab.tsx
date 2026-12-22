import { t } from '@/lib/i18n';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { ErrorState, StaleNotice } from '@/components/shared/state';
import type { Resource } from '@/hooks/useResource';
import * as React from 'react';
import { Plus } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import type { SnapshotSchedule } from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { duration, number, utcTimestamp } from '@/lib/format';
import { ScheduleCreateSheet } from './ScheduleCreateSheet';

export interface SnapshotsDrTabProps {
  schedules: Resource<SnapshotSchedule[]>;
  oldestPinTtlSecs: number | null;
  csrfToken: string;
  onReload: () => Promise<void>;
}

export function SnapshotsDrTab({
  schedules,
  oldestPinTtlSecs,
  csrfToken,
  onReload,
}: SnapshotsDrTabProps) {
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const { data, error, updatedAt, refreshing, reload } = schedules;
  const paged = paginateSlice(data ?? [], page, pageSize);
  const subject = t('automation.subject_schedules');

  return (
    <>
      {data !== undefined && error && (
        <StaleNotice
          error={error}
          subject={subject}
          updatedAt={updatedAt}
          onRetry={() => void reload()}
          retrying={refreshing}
        />
      )}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted">{t('schedules.kpi_count')}</div>
            <div className="mt-1 text-xl font-semibold tabular-nums">
              {number(data?.length)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted">{t('schedules.kpi_chain_mode')}</div>
            <div className="mt-1 text-sm font-semibold text-ink">
              BLAKE3 Chunk Delta + PITR
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted">{t('schedules.kpi_pin_ttl')}</div>
            <div className="mt-1 text-xl font-semibold tabular-nums">
              {oldestPinTtlSecs != null ? duration(oldestPinTtlSecs) : '-'}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-wrap">
          <CardTitle>{t('schedules.card_title')}</CardTitle>
          <Button size="sm" variant="primary" onClick={() => setSheetOpen(true)} icon={Plus}>
            {t('schedules.add')}
          </Button>
        </CardHeader>
        {data === undefined && error ? (
          <ErrorState
            error={error}
            subject={subject}
            onRetry={() => void reload()}
            retrying={refreshing}
            className="border-0 bg-transparent"
          />
        ) : (
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('schedules.schedule_id')}</TableHead>
                  <TableHead>{t('schedules.dataset')}</TableHead>
                  <TableHead>{t('schedules.col_cadence')}</TableHead>
                  <TableHead>{t('schedules.col_retention')}</TableHead>
                  <TableHead>{t('schedules.col_last_run')}</TableHead>
                  <TableHead>{t('common.status')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {paged.rows.length === 0 ? (
                  <TableEmptyRow
                    colSpan={6}
                    message={t('empty.backup_schedules')}
                    loading={data === undefined}
                  />
                ) : (
                  paged.rows.map((s) => (
                    <TableRow key={s.schedule_id}>
                      <TableCell className="font-code font-medium">
                        {s.schedule_id}
                      </TableCell>
                      <TableCell className="font-code text-xs">{s.dataset}</TableCell>
                      <TableCell className="tabular-nums text-xs">
                        {t('schedules.every', { interval: duration(s.interval_secs) })}
                      </TableCell>
                      <TableCell className="tabular-nums text-xs">
                        {t('schedules.retention_value', {
                          keep: number(s.keep_last),
                          max: duration(s.max_age_secs),
                        })}
                      </TableCell>
                      <TableCell className="tabular-nums text-xs">
                        {utcTimestamp(s.last_run_ms)}
                      </TableCell>
                      <TableCell>
                        <StatusLabel state={s.enabled ? 'enabled' : 'disabled'} />
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            <PaginationBar
              total={paged.window.total}
              page={paged.window.page}
              pageSize={pageSize}
              onPageChange={setPage}
              onPageSizeChange={setPageSize}
              ariaLabel={t('schedules.pagination')}
            />
          </div>
        )}
      </Card>

      <ScheduleCreateSheet
        open={sheetOpen}
        onOpenChange={setSheetOpen}
        csrfToken={csrfToken}
        onSaved={onReload}
      />
    </>
  );
}
