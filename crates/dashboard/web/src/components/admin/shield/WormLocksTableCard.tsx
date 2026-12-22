import * as React from 'react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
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
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { WormLockRecord } from '@/lib/types';
import { leftText } from './PlainValues';

export interface WormLocksTableCardProps {
  locks: readonly WormLockRecord[];
  onRequestRestore: (lock: WormLockRecord) => void;
}

/** Schedules seal their snapshots with the same lock; those are routine, not incidents. */
const isScheduled = (lock: WormLockRecord) => lock.sealed_by === 'gamja-snapshot-scheduler';

export function WormLocksTableCard({ locks, onRequestRestore }: WormLocksTableCardProps) {
  const idPrefix = React.useId();
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const sorted = [...locks].sort(
    (a, b) =>
      Number(isScheduled(a)) - Number(isScheduled(b)) || b.sealed_at_ms - a.sealed_at_ms,
  );
  const paged = paginateSlice(sorted, page, pageSize);
  const any = locks.length > 0;
  const scheduled = locks.filter(isScheduled).length;

  return (
    <Card className="overflow-hidden">
      <CardHeader className={any ? undefined : 'border-b-0'}>
        <div>
          <CardTitle>
            {t(`deliverySecurity.${any ? 'locks_title' : 'locks_none_title'}`, {
              attack: number(locks.length - scheduled),
              scheduled: number(scheduled),
            })}
          </CardTitle>
          {any && (
            <p className="max-w-2xl text-pretty text-sm text-ink2">{t('deliverySecurity.locks_desc')}</p>
          )}
        </div>
      </CardHeader>
      {any && (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('deliverySecurity.locked_data')}</TableHead>
              <TableHead>{t('deliverySecurity.locked_by')}</TableHead>
              <TableHead>{t('deliverySecurity.snapshot')}</TableHead>
              <TableHead>{t('deliverySecurity.locked_until')}</TableHead>
              <TableHead className="text-right">{t('common.action')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.map((lock, index) => (
              // Each shard numbers its own locks, so an ID can repeat in another scope.
              <TableRow key={`${lock.scope}/${lock.lock_id}`}>
                <TableCell id={`${idPrefix}${index}`} className="font-code *:wrap-anywhere">
                  <div className="font-medium">{lock.scope}</div>
                  <div className="text-xs text-ink3">{lock.lock_id}</div>
                </TableCell>
                <TableCell className="*:wrap-anywhere">
                  {isScheduled(lock) ? (
                    t('deliverySecurity.locked_by_schedule')
                  ) : (
                    <>
                      <div>{t('deliverySecurity.locked_by_attack')}</div>
                      <div className="font-code text-xs text-ink2">{lock.principal_id}</div>
                    </>
                  )}
                </TableCell>
                <TableCell className="*:wrap-anywhere">
                  <div className="tabular-nums">{utcTimestamp(lock.sealed_at_ms)}</div>
                  <div className="font-code text-xs text-ink3">{lock.snapshot_id}</div>
                </TableCell>
                <TableCell>
                  <div className="tabular-nums">{utcTimestamp(lock.retain_until_ms)}</div>
                  <div className="text-xs text-ink3">{leftText(lock.retain_until_ms)}</div>
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    size="sm"
                    aria-describedby={`${idPrefix}${index}`}
                    onClick={() => onRequestRestore(lock)}
                  >
                    {t('shield.restore')}
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <PaginationBar
        total={locks.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel={t('deliverySecurity.locks_pagination')}
      />
    </Card>
  );
}
