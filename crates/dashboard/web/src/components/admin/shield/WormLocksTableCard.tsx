import * as React from 'react';
import { RotateCcw } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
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
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { WormLockRecord } from '@/lib/types';

export interface WormLocksTableCardProps {
  locks: readonly WormLockRecord[];
  onRequestRestore: (lock: WormLockRecord) => void;
}

export function WormLocksTableCard({ locks, onRequestRestore }: WormLocksTableCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(locks, page, pageSize);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('shield.worm_title')}</CardTitle>
      </CardHeader>
      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('shield.col_lock_id')}</TableHead>
              <TableHead>{t('shield.col_scope')}</TableHead>
              <TableHead>{t('shield.col_snapshot_gen')}</TableHead>
              <TableHead>{t('shield.col_principal')}</TableHead>
              <TableHead>{t('shield.col_retain_until')}</TableHead>
              <TableHead className="text-right">{t('common.action')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={6} message={t('shield.worm_empty')} />
            ) : (
              paged.rows.map((lock) => (
                <TableRow key={lock.lock_id}>
                  <TableCell className="font-code font-medium">{lock.lock_id}</TableCell>
                  <TableCell className="font-code text-sm">{lock.scope}</TableCell>
                  <TableCell className="font-code text-sm">
                    {t('shield.snapshot_gen', { snapshot: lock.snapshot_id, gen: lock.base_generation })}
                  </TableCell>
                  <TableCell className="font-code text-sm">{lock.principal_id}</TableCell>
                  <TableCell className="tabular-nums text-sm">
                    {utcTimestamp(lock.retain_until_ms)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={() => onRequestRestore(lock)}
                      icon={RotateCcw}
                    >
                      {t('shield.restore')}
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={locks.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('shield.worm_pagination')}
        />
      </div>
    </Card>
  );
}
