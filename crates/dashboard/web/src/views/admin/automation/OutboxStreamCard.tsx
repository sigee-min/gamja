import * as React from 'react';
import { Pause, Play } from 'lucide-react';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { Name } from '@/components/shared/Name';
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
import type { OutboxEventRecord } from '@/lib/types';

export interface OutboxStreamCardProps {
  events: OutboxEventRecord[];
  streaming: boolean;
  onToggleStreaming: () => void;
}

export function OutboxStreamCard({ events, streaming, onToggleStreaming }: OutboxStreamCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(events, page, pageSize);

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div>
          <CardTitle>{t('deliverySecurity.events_title')}</CardTitle>
          <p className="text-sm text-ink2">{t('deliverySecurity.events_desc')}</p>
        </div>
        <Button size="sm" onClick={onToggleStreaming} icon={streaming ? Pause : Play}>
          {t(`deliverySecurity.${streaming ? 'events_pause' : 'events_resume'}`)}
        </Button>
      </CardHeader>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('deliverySecurity.event')}</TableHead>
            <TableHead>{t('deliverySecurity.subject')}</TableHead>
            <TableHead>{t('deliverySecurity.severity')}</TableHead>
            <TableHead>{t('deliverySecurity.when')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableEmptyRow colSpan={4} message={t('deliverySecurity.events_none')} />
          ) : (
            paged.rows.map((rec) => {
              const ev = rec.event ?? rec;
              const type = ev.type || ev.event_type;
              const summary = typeof ev.data?.summary === 'string' ? ev.data.summary : ev.source;
              return (
                <TableRow key={rec.seq}>
                  <TableCell className="*:wrap-anywhere">
                    {type ? <Name>{type}</Name> : <div>{t('deliverySecurity.event_missing')}</div>}
                    {summary && <div className="text-ink2">{summary}</div>}
                  </TableCell>
                  <TableCell>{ev.subject ? <Name>{ev.subject}</Name> : '-'}</TableCell>
                  <TableCell>
                    <StatusLabel state={ev.severity || 'info'} />
                  </TableCell>
                  <TableCell>
                    <div className="tabular-nums">{utcTimestamp(ev.time_ms ?? rec.created_at_ms)}</div>
                    <div className="text-xs text-ink3">#{rec.seq}</div>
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
        ariaLabel={t('deliverySecurity.events_pagination')}
      />
    </Card>
  );
}
