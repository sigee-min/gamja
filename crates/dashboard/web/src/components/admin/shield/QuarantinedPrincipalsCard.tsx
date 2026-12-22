import { Unlock } from 'lucide-react';
import * as React from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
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
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(principals, page, pageSize);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('shield.quarantine_title')}</CardTitle>
      </CardHeader>
      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('shield.col_principal')}</TableHead>
              <TableHead>{t('shield.col_incident')}</TableHead>
              <TableHead>{t('shield.col_worm_lock')}</TableHead>
              <TableHead>{t('shield.col_reason')}</TableHead>
              <TableHead>{t('common.status')}</TableHead>
              <TableHead className="text-right">{t('common.action')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={6} message={t('shield.quarantine_empty')} />
            ) : (
              paged.rows.map((q) => (
                <TableRow key={q.principal_id}>
                  <TableCell className="font-code font-medium">{q.principal_id}</TableCell>
                  <TableCell className="font-code text-sm">{q.incident_id}</TableCell>
                  <TableCell className="font-code text-sm">
                    {q.worm_lock_id || '-'}
                  </TableCell>
                  <TableCell className="text-sm">{q.reason}</TableCell>
                  <TableCell>
                    <StatusLabel state="fenced" />
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={() => onRequestRelease(q)}
                     icon={Unlock}>
                      <span>{t('shield.release')}</span>
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={principals.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('shield.quarantine_pagination')}
        />
      </div>
    </Card>
  );
}
