import { t } from '@/lib/i18n';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import * as React from 'react';
import { Radio } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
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
import { utcTimestamp } from '@/lib/format';
import type { OutboxEventRecord } from '@/lib/types';

export interface OutboxStreamCardProps {
  events: OutboxEventRecord[];
  streaming: boolean;
  onToggleStreaming: () => void;
}

export function OutboxStreamCard({
  events,
  streaming,
  onToggleStreaming,
}: OutboxStreamCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(events, page, pageSize);

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle>{t('outbox.title')}</CardTitle>
        <Button
          size="sm"
          variant={streaming ? 'primary' : 'secondary'}
          onClick={onToggleStreaming}
          icon={Radio}
        >
          {streaming ? t('outbox.sse_live') : t('outbox.sse_paused')}
        </Button>
      </CardHeader>
      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('outbox.col_seq')}</TableHead>
              <TableHead>{t('outbox.col_timestamp')}</TableHead>
              <TableHead>{t('outbox.col_type')}</TableHead>
              <TableHead>{t('outbox.col_subject')}</TableHead>
              <TableHead>{t('outbox.col_severity')}</TableHead>
              <TableHead>{t('outbox.col_summary')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={6} message={t('empty.outbox')} />
            ) : (
              paged.rows.map((rec) => {
                const ev = rec.event ?? rec;
                const ts = ev.time_ms ?? rec.created_at_ms;
                const summary =
                  typeof ev.data?.summary === 'string'
                    ? ev.data.summary
                    : ev.source || '-';
                return (
                  <TableRow key={rec.seq}>
                    <TableCell className="tabular-nums">#{rec.seq}</TableCell>
                    <TableCell className="tabular-nums text-sm">
                      {utcTimestamp(ts)}
                    </TableCell>
                    <TableCell className="font-code text-sm">
                      {ev.type || ev.event_type || '-'}
                    </TableCell>
                    <TableCell className="font-code text-sm">
                      {ev.subject || '-'}
                    </TableCell>
                    <TableCell>
                      <StatusLabel state={ev.severity || 'info'} />
                    </TableCell>
                    <TableCell className="max-w-xs truncate text-sm text-ink3">
                      {summary}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={events.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('outbox.pagination')}
        />
      </div>
    </Card>
  );
}
