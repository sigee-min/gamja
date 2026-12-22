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
import type { QuarantinedPrincipal } from '@/lib/types';

export interface QuarantinedPrincipalsCardProps {
  principals: readonly QuarantinedPrincipal[];
  onRequestRelease: (principal: QuarantinedPrincipal) => void;
}

export function QuarantinedPrincipalsCard({
  principals,
  onRequestRelease,
}: QuarantinedPrincipalsCardProps) {
  const idPrefix = React.useId();
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(principals, page, pageSize);
  const any = principals.length > 0;

  return (
    <Card className="overflow-hidden">
      <CardHeader className={any ? undefined : 'border-b-0'}>
        <div>
          <CardTitle>
            {t(`deliverySecurity.${any ? 'blocked_title' : 'blocked_none_title'}`, {
              n: number(principals.length),
            })}
          </CardTitle>
          {any && (
            <p className="max-w-2xl text-pretty text-sm text-ink2">
              {t('deliverySecurity.blocked_desc')}
            </p>
          )}
        </div>
      </CardHeader>
      {any && (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('deliverySecurity.account')}</TableHead>
              <TableHead>{t('deliverySecurity.blocked_why')}</TableHead>
              <TableHead>{t('deliverySecurity.blocked_since')}</TableHead>
              <TableHead>{t('deliverySecurity.incident')}</TableHead>
              <TableHead className="text-right">{t('common.action')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.map((q, index) => (
              <TableRow key={q.principal_id}>
                <TableCell
                  id={`${idPrefix}${index}`}
                  className="font-code font-medium wrap-anywhere"
                >
                  {q.principal_id}
                </TableCell>
                <TableCell className="wrap-anywhere">{q.reason}</TableCell>
                <TableCell>
                  <span className="tabular-nums">{utcTimestamp(q.quarantined_at_ms)}</span>
                </TableCell>
                <TableCell className="font-code *:wrap-anywhere">
                  <div>{q.incident_id}</div>
                  {q.worm_lock_id && (
                    <div className="text-xs text-ink3">{q.worm_lock_id}</div>
                  )}
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    size="sm"
                    aria-describedby={`${idPrefix}${index}`}
                    onClick={() => onRequestRelease(q)}
                  >
                    {t('shield.release')}
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <PaginationBar
        total={principals.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel={t('deliverySecurity.blocked_pagination')}
      />
    </Card>
  );
}
