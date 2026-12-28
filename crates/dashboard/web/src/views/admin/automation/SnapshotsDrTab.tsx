import * as React from 'react';
import { Plus } from 'lucide-react';
import { agoText, remainingText, spanText } from '@/components/admin/shield/PlainValues';
import { StatusLabel } from '@/components/shared/StatusLabel';
import type { SnapshotSchedule } from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { ErrorState, StaleNotice } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { Resource } from '@/hooks/useResource';
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import { ScheduleCreateSheet } from './ScheduleCreateSheet';

export interface SnapshotsDrTabProps {
  schedules: Resource<SnapshotSchedule[]>;
  csrfToken: string;
  onReload: () => Promise<void>;
}

type ScheduleState = 'missed' | 'unreported' | 'on' | 'off';

const STATE_ORDER: Record<ScheduleState, number> = { missed: 0, unreported: 1, on: 2, off: 3 };
const STATE_TONES: Record<ScheduleState, string> = {
  missed: 'failed',
  unreported: 'unknown',
  on: 'ok',
  off: 'disabled',
};

/** Runs start on whole multiples of the interval, so a gap of two intervals skipped one. */
function scheduleState(schedule: SnapshotSchedule, now: number): ScheduleState {
  if (!schedule.enabled) return 'off';
  if (!schedule.last_run_ms) return 'unreported';
  return now - schedule.last_run_ms > 2 * schedule.interval_secs * 1_000 ? 'missed' : 'on';
}

export function SnapshotsDrTab({ schedules, csrfToken, onReload }: SnapshotsDrTabProps) {
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);
  const { data, error, updatedAt, refreshing, reload } = schedules;
  const subject = t('nav.snapshots');
  const now = Date.now();
  const rows = (data ?? [])
    .map((schedule) => ({ schedule, state: scheduleState(schedule, now) }))
    .sort((a, b) => STATE_ORDER[a.state] - STATE_ORDER[b.state]);
  const count = (state: ScheduleState) => rows.filter((row) => row.state === state).length;
  const paged = paginateSlice(rows, page, pageSize);

  let title = subject;
  if (data) {
    title = t('deliverySecurity.schedules_count', {
      on: number(rows.length - count('off')),
      total: number(rows.length),
    });
    if (count('missed') > 0) {
      title = t('deliverySecurity.schedules_missed', {
        n: number(count('missed')),
        total: number(rows.length),
      });
    } else if (rows.length === 0) title = t('deliverySecurity.schedules_none_title');
  }

  return (
    <div className="space-y-4">
      {data !== undefined && error && (
        <StaleNotice
          error={error}
          subject={subject}
          updatedAt={updatedAt}
          onRetry={() => void reload()}
          retrying={refreshing}
        />
      )}
      {data === undefined && error ? (
        <ErrorState
          error={error}
          subject={subject}
          onRetry={() => void reload()}
          retrying={refreshing}
        />
      ) : (
        <Card className="overflow-hidden">
          <CardHeader>
            <CardTitle>{title}</CardTitle>
            <Button size="sm" variant="primary" onClick={() => setSheetOpen(true)} icon={Plus}>
              {t('deliverySecurity.add_schedule')}
            </Button>
          </CardHeader>
          {count('unreported') > 0 && (
            <div className="border-b border-line px-4 py-3 text-sm">
              <p className="max-w-2xl text-pretty text-ink2">
                {t('deliverySecurity.schedules_unreported')}
              </p>
              <a
                className="inline-block py-1 text-accent underline phone:py-3"
                href="#/admin/security/shield"
              >
                {t('deliverySecurity.schedules_find')}
              </a>
            </div>
          )}
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('deliverySecurity.schedule')}</TableHead>
                <TableHead>{t('common.status')}</TableHead>
                <TableHead>{t('deliverySecurity.last_run')}</TableHead>
                <TableHead>{t('deliverySecurity.next_run')}</TableHead>
                <TableHead>{t('deliverySecurity.keeps')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.length === 0 ? (
                <TableEmptyRow
                  colSpan={5}
                  message={t('deliverySecurity.schedules_none')}
                  loading={data === undefined}
                />
              ) : (
                paged.rows.map(({ schedule: s, state }) => {
                  const intervalMs = s.interval_secs * 1_000;
                  const nextRun = (Math.floor(now / intervalMs) + 1) * intervalMs;
                  return (
                    <TableRow key={s.schedule_id}>
                      <TableCell className="*:wrap-anywhere">
                        <div className="font-code font-medium">{s.dataset}</div>
                        <div className="font-code text-xs text-ink3">{s.schedule_id}</div>
                      </TableCell>
                      <TableCell>
                        <StatusLabel
                          state={STATE_TONES[state]}
                          label={t(`deliverySecurity.schedule_${state}`)}
                        />
                      </TableCell>
                      <TableCell>
                        {s.last_run_ms ? (
                          <>
                            <div className="tabular-nums">{utcTimestamp(s.last_run_ms)}</div>
                            {now - s.last_run_ms < 86_400_000 && (
                              <div className="text-xs text-ink3">{agoText(s.last_run_ms, now)}</div>
                            )}
                          </>
                        ) : (
                          t('deliverySecurity.not_reported')
                        )}
                      </TableCell>
                      <TableCell>
                        {s.enabled ? (
                          <>
                            <div className="tabular-nums">{utcTimestamp(nextRun)}</div>
                            <div className="text-xs text-ink3">
                              {t('deliverySecurity.next_run_in', {
                                span: remainingText(nextRun - now),
                                interval: spanText(s.interval_secs),
                              })}
                            </div>
                          </>
                        ) : (
                          t('deliverySecurity.no_next_run')
                        )}
                      </TableCell>
                      <TableCell className="md:min-w-32">
                        {t('deliverySecurity.keeps_value', {
                          keep: number(s.keep_last),
                          max: spanText(s.max_age_secs),
                        })}
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={paged.window.total}
            page={paged.window.page}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            ariaLabel={t('deliverySecurity.schedules_pagination')}
          />
        </Card>
      )}

      <ScheduleCreateSheet
        open={sheetOpen}
        onOpenChange={setSheetOpen}
        takenIds={data?.map((schedule) => schedule.schedule_id)}
        csrfToken={csrfToken}
        onSaved={onReload}
      />
    </div>
  );
}
