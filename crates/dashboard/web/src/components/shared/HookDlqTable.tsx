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
import { number } from '@/lib/format';
import type { HookDlqEntry } from '@/lib/types';

export interface HookDlqTableLabels {
  title: string;
  replayAll: string;
  replayingAll: string;
  replay: string;
  emptyMessage: string;
  paginationAriaLabel: string;
  columns: {
    entryId: string;
    hookId: string;
    eventType: string;
    attempts: string;
    lastError: string;
    action: string;
  };
}

export interface HookDlqTableProps {
  entries: readonly HookDlqEntry[];
  busyEntryId: string | null;
  replayingAll: boolean;
  onReplayOne: (entryId: string) => void;
  onReplayAll: () => void;
  labels: HookDlqTableLabels;
  defaultPageSize?: number;
  headerActions?: React.ReactNode;
}

export function HookDlqTable({
  entries,
  busyEntryId,
  replayingAll,
  onReplayOne,
  onReplayAll,
  labels,
  defaultPageSize = 5,
  headerActions,
}: HookDlqTableProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(defaultPageSize);
  const paged = paginateSlice(entries, page, pageSize);

  React.useEffect(() => {
    if (page !== paged.window.page) {
      setPage(paged.window.page);
    }
  }, [page, paged.window.page]);

  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex-wrap">
        <CardTitle>{labels.title}</CardTitle>
        <div className="flex items-center gap-2">
          <Button
            variant="primary"
            size="sm"
            disabled={entries.length === 0 || replayingAll}
            onClick={onReplayAll}
            icon={RotateCcw}
          >
            {replayingAll ? labels.replayingAll : labels.replayAll}
          </Button>
          {headerActions}
        </div>
      </CardHeader>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{labels.columns.entryId}</TableHead>
            <TableHead>{labels.columns.hookId}</TableHead>
            <TableHead>{labels.columns.eventType}</TableHead>
            <TableHead>{labels.columns.attempts}</TableHead>
            <TableHead>{labels.columns.lastError}</TableHead>
            <TableHead className="text-right">{labels.columns.action}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableEmptyRow colSpan={6} message={labels.emptyMessage} />
          ) : (
            paged.rows.map((entry) => (
              <TableRow key={entry.entry_id}>
                <TableCell className="font-code text-sm">{entry.entry_id}</TableCell>
                <TableCell className="font-code text-sm">{entry.hook_id}</TableCell>
                <TableCell className="font-code text-sm">
                  {entry.event?.type || entry.event?.event_type || '-'}
                </TableCell>
                <TableCell className="text-sm tabular-nums">
                  {number(entry.attempts)}
                </TableCell>
                <TableCell
                  className="max-w-xs truncate text-sm text-bad"
                  title={entry.last_error || undefined}
                >
                  {entry.last_error || '-'}
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busyEntryId === entry.entry_id || replayingAll}
                    onClick={() => onReplayOne(entry.entry_id)}
                    icon={RotateCcw}
                  >
                    {labels.replay}
                  </Button>
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>

      <PaginationBar
        total={entries.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel={labels.paginationAriaLabel}
      />
    </Card>
  );
}
