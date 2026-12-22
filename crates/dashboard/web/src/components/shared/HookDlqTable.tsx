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
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { HookDlqEntry } from '@/lib/types';

export interface HookDlqTableLabels {
  title: string;
  replayAll: string;
  replayingAll: string;
  replay: string;
  emptyMessage: string;
  paginationAriaLabel: string;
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
  /** Says more about the webhook of a row than its ID. */
  renderWebhook?: (hookId: string) => React.ReactNode;
  /** What the operator must know before a replay, between the title and the rows. */
  children?: React.ReactNode;
}

export function hookFailureReason(error: string | null | undefined): string {
  const status = /^HTTP (\d{3})$/.exec(error ?? '')?.[1];
  if (status) return t('deliverySecurity.reason_status', { status });
  return error || t('deliverySecurity.reason_missing');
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
  renderWebhook,
  children,
}: HookDlqTableProps) {
  const entryIdPrefix = React.useId();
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
      <CardHeader>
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
      {children}

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('deliverySecurity.failed_event')}</TableHead>
            <TableHead>{t('deliverySecurity.webhook')}</TableHead>
            <TableHead>{t('deliverySecurity.reason')}</TableHead>
            <TableHead className="text-right">{labels.replay}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableEmptyRow colSpan={4} message={labels.emptyMessage} />
          ) : (
            paged.rows.map((entry) => (
              <TableRow key={entry.entry_id}>
                <TableCell className="font-code *:wrap-anywhere">
                  <div className="font-medium">
                    {entry.event?.type ||
                      entry.event?.event_type ||
                      t('deliverySecurity.event_missing')}
                  </div>
                  <div id={`${entryIdPrefix}${entry.entry_id}`} className="text-xs text-ink3">
                    {entry.entry_id}
                  </div>
                </TableCell>
                <TableCell className="*:wrap-anywhere">
                  {renderWebhook?.(entry.hook_id) ?? (
                    <span className="font-code">{entry.hook_id}</span>
                  )}
                </TableCell>
                <TableCell className="*:wrap-anywhere">
                  <div>{hookFailureReason(entry.last_error)}</div>
                  <div className="text-xs text-ink3 tabular-nums">
                    {t('deliverySecurity.attempts', { n: number(entry.attempts) })},{' '}
                    <span className="inline-block">
                      {entry.failed_at_ms
                        ? t('deliverySecurity.last_attempt', {
                            time: utcTimestamp(entry.failed_at_ms),
                          })
                        : t('deliverySecurity.no_attempt_time')}
                    </span>
                  </div>
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    size="sm"
                    disabled={busyEntryId === entry.entry_id || replayingAll}
                    onClick={() => onReplayOne(entry.entry_id)}
                    aria-describedby={`${entryIdPrefix}${entry.entry_id}`}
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
