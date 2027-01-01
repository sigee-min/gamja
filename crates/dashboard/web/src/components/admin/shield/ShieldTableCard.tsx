import * as React from 'react';
import { PaginationBar, useSlicePagination } from '@/components/shared/PaginationBar';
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

export interface ShieldTableCardProps<T> {
  title: string;
  /** Shown only while there are rows. */
  description: string;
  headings: readonly string[];
  /** In display order. */
  rows: readonly T[];
  rowKey: (row: T) => string;
  /** One cell per heading; the cell that names the row carries `nameId`. */
  cells: (row: T, nameId: string) => React.ReactNode;
  actionLabel: string;
  onAction: (row: T) => void;
  paginationLabel: string;
}

export function ShieldTableCard<T>({
  title, description, headings, rows, rowKey, cells, actionLabel, onAction, paginationLabel,
}: ShieldTableCardProps<T>) {
  const idPrefix = React.useId();
  const paged = useSlicePagination(rows, 5);
  const any = rows.length > 0;

  return (
    <Card className="overflow-hidden">
      <CardHeader className={any ? undefined : 'border-b-0'}>
        <div>
          <CardTitle>{title}</CardTitle>
          {any && <p className="max-w-2xl text-pretty text-sm text-ink2">{description}</p>}
        </div>
      </CardHeader>
      {any && (
        <Table>
          <TableHeader>
            <TableRow>
              {headings.map((heading) => <TableHead key={heading}>{heading}</TableHead>)}
              <TableHead className="text-right">{t('common.action')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.map((row, index) => (
              <TableRow key={rowKey(row)}>
                {cells(row, `${idPrefix}${index}`)}
                <TableCell className="text-right">
                  <Button size="sm" aria-describedby={`${idPrefix}${index}`} onClick={() => onAction(row)}>
                    {actionLabel}
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <PaginationBar {...paged.barProps} ariaLabel={paginationLabel} />
    </Card>
  );
}
