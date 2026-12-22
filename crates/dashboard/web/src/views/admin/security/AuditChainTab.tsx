import { t } from '@/lib/i18n';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import * as React from 'react';
import { Search, ShieldCheck } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ErrorState, StaleNotice } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import { getAuditLog } from '@/lib/api';
import { number, utcTimestamp } from '@/lib/format';
import type { ClusterSnapshot } from '@/lib/types';

export function AuditChainTab({ snapshot }: { snapshot: ClusterSnapshot }) {
  const audit = useResource(
    (options) => getAuditLog({ after_seq: 0, limit: 200 }, options),
    [],
    { pollKey: snapshot.captured_at_ms },
  );
  const auditEntries = React.useMemo(
    () => [...(audit.data?.entries ?? [])].reverse(),
    [audit.data],
  );
  // Fall back to the cluster snapshot's audit head while the audit log is unavailable.
  const auditHeadSeq = audit.data?.head_seq ?? snapshot.audit_head_seq;
  const auditHeadHash = audit.data?.head_hash || snapshot.audit_head_hash;
  const [auditQuery, setAuditQuery] = React.useState('');
  const [auditOutcome, setAuditOutcome] = React.useState<'all' | 'ok' | 'error'>('all');
  const [auditPage, setAuditPage] = React.useState(1);
  const [auditPageSize, setAuditPageSize] = React.useState(10);

  const filteredAudit = React.useMemo(() => {
    const q = auditQuery.trim().toLowerCase();
    return auditEntries.filter((entry) => {
      const normalizedOutcome = (entry.outcome ?? '').toLowerCase();
      if (auditOutcome === 'ok' && normalizedOutcome !== 'ok' && normalizedOutcome !== 'success') {
        return false;
      }
      if (auditOutcome === 'error' && (normalizedOutcome === 'ok' || normalizedOutcome === 'success')) {
        return false;
      }
      if (!q) return true;
      return `${entry.actor ?? ''} ${entry.action ?? ''} ${entry.target ?? ''} ${entry.outcome ?? ''} ${entry.detail ?? ''} ${entry.entry_hash ?? ''}`
        .toLowerCase()
        .includes(q);
    });
  }, [auditEntries, auditQuery, auditOutcome]);

  const pagedAudit = paginateSlice(filteredAudit, auditPage, auditPageSize);

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-4 w-4 text-ink3" />
          <CardTitle>{t('audit.title')}</CardTitle>
          <span className="font-code text-sm text-ink3">
            {t('audit.head', {
              seq: number(auditHeadSeq),
              hash: auditHeadHash ? `${auditHeadHash.slice(0, 16)}...` : '-',
            })}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-52">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink3" />
            <Input
              value={auditQuery}
              onChange={(e) => {
                setAuditQuery(e.target.value);
                setAuditPage(1);
              }}
              placeholder={t('audit.filter_placeholder')}
              className="pl-8"
              aria-label={t('audit.filter_label')}
            />
          </div>

          <Select
            value={auditOutcome}
            onValueChange={(v) => {
              setAuditOutcome(v as 'all' | 'ok' | 'error');
              setAuditPage(1);
            }}
          >
            <SelectTrigger className="w-[140px]" aria-label={t('audit.outcome_filter')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('audit.all_outcomes')}</SelectItem>
              <SelectItem value="ok">{t('audit.outcome_ok')}</SelectItem>
              <SelectItem value="error">{t('audit.outcome_error')}</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </CardHeader>

      {audit.data !== undefined && audit.error && (
        <StaleNotice
          error={audit.error}
          subject={t('audit.subject')}
          updatedAt={audit.updatedAt}
          onRetry={() => void audit.reload()}
          retrying={audit.refreshing}
          className="m-4 mb-0"
        />
      )}

      {audit.data === undefined && audit.error ? (
        <ErrorState
          error={audit.error}
          subject={t('audit.subject')}
          onRetry={() => void audit.reload()}
          retrying={audit.refreshing}
          className="border-0 bg-transparent"
        />
      ) : (
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('outbox.col_seq')}</TableHead>
                <TableHead>{t('outbox.col_timestamp')}</TableHead>
                <TableHead>{t('audit.col_actor')}</TableHead>
                <TableHead>{t('common.action')}</TableHead>
                <TableHead>{t('audit.col_target')}</TableHead>
                <TableHead>{t('audit.col_outcome')}</TableHead>
                <TableHead>{t('audit.col_entry_hash')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedAudit.rows.length === 0 ? (
                <TableEmptyRow
                    colSpan={7}
                    message={t('empty.audit')}
                    loading={audit.data === undefined}
                  />
              ) : (
                pagedAudit.rows.map((entry) => (
                  <TableRow key={entry.seq}>
                    <TableCell className="tabular-nums">#{entry.seq}</TableCell>
                    <TableCell className="tabular-nums text-sm">
                      {utcTimestamp(entry.timestamp_ms)}
                    </TableCell>
                    <TableCell className="font-code text-sm">
                      {entry.actor ?? '-'} ({entry.actor_role ?? '-'})
                    </TableCell>
                    <TableCell className="font-code text-sm">{entry.action ?? '-'}</TableCell>
                    <TableCell className="font-code text-sm">{entry.target ?? '-'}</TableCell>
                    <TableCell>
                      <StatusLabel state={(entry.outcome ?? '').toLowerCase()} />
                    </TableCell>
                    <TableCell className="font-code text-sm text-ink3">
                      {entry.entry_hash ? `${entry.entry_hash.slice(0, 16)}...` : '-'}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={filteredAudit.length}
            page={pagedAudit.window.page}
            pageSize={auditPageSize}
            onPageChange={setAuditPage}
            onPageSizeChange={setAuditPageSize}
            ariaLabel={t('audit.pagination')}
          />
        </div>
      )}
    </Card>
  );
}
