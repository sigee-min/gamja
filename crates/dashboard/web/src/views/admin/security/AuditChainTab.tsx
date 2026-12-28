import * as React from 'react';
import { CopyHash } from '@/components/admin/shield/PlainValues';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { ErrorState, StaleNotice } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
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
import { useResource } from '@/hooks/useResource';
import { getAuditLog } from '@/lib/api';
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AuditEntry, ClusterSnapshot } from '@/lib/types';

/** The server returns the entries after a number, at most 256; the rest is room for new ones. */
const WINDOW = 200;
const LIMIT = 256;
const RESULTS = ['all', 'ok', 'error'] as const;
type ResultFilter = (typeof RESULTS)[number];

interface AuditFilter {
  q: string;
  result: ResultFilter;
}

/** The filter lives behind the page in the address, so a reload or a shared link keeps it. */
function readFilter(): AuditFilter {
  const params = new URLSearchParams(window.location.hash.split('?')[1]);
  const result = RESULTS.find((value) => value === params.get('result'));
  return { q: params.get('q') ?? '', result: result ?? 'all' };
}

function writeFilter({ q, result }: AuditFilter) {
  const params = new URLSearchParams();
  if (q) params.set('q', q);
  if (result !== 'all') params.set('result', result);
  const page = window.location.hash.split('?')[0] || '#';
  window.history.replaceState(window.history.state, '', `${page}${params.size ? `?${params}` : ''}`);
}

function matches(entry: AuditEntry, { q, result }: AuditFilter): boolean {
  const done = ['ok', 'success'].includes((entry.outcome ?? '').toLowerCase());
  if (result !== 'all' && done !== (result === 'ok')) return false;
  return [
    entry.actor,
    entry.actor_role,
    entry.action,
    entry.target,
    entry.outcome,
    entry.detail,
    entry.entry_hash,
  ]
    .join(' ')
    .toLowerCase()
    .includes(q.trim().toLowerCase());
}

export function AuditChainTab({ snapshot }: { snapshot: ClusterSnapshot }) {
  // The last entry of an older page; `null` follows the newest entry.
  const [until, setUntil] = React.useState<number | null>(null);
  const after = Math.max(0, (until ?? snapshot.audit_head_seq) - WINDOW);
  const audit = useResource(
    (options) =>
      getAuditLog({ after_seq: after, limit: until === null ? LIMIT : WINDOW }, options),
    [until],
    { key: String(until), pollKey: snapshot.captured_at_ms },
  );
  const [filter, setFilter] = React.useState(readFilter);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(25);

  React.useEffect(() => {
    const follow = () => setFilter(readFilter());
    window.addEventListener('hashchange', follow);
    return () => window.removeEventListener('hashchange', follow);
  }, []);

  function changeFilter(next: AuditFilter) {
    setFilter(next);
    writeFilter(next);
    setPage(1);
  }

  function showUntil(next: number | null) {
    setUntil(next);
    setPage(1);
  }

  const entries = React.useMemo(() => [...(audit.data?.entries ?? [])].reverse(), [audit.data]);
  const filtered = entries.filter((entry) => matches(entry, filter));
  const paged = paginateSlice(filtered, page, pageSize);
  const filtering = !!filter.q.trim() || filter.result !== 'all';
  // Fall back to the cluster snapshot's head while the audit log is unavailable.
  const headSeq = audit.data?.head_seq ?? snapshot.audit_head_seq;
  const headHash = audit.data?.head_hash || snapshot.audit_head_hash;
  const range = {
    n: number(filtered.length),
    shown: number(entries.length),
    from: number(entries.at(-1)?.seq),
    to: number(entries[0]?.seq),
    total: number(headSeq),
  };

  let title = t('nav.audit');
  if (entries.length > 0) {
    title = t(`deliverySecurity.${filtering ? 'audit_filtered' : 'audit_range'}`, range);
  }

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div>
          <CardTitle>{title}</CardTitle>
          {filtering && entries.length > 0 && (
            <p className="text-sm text-ink2">{t('deliverySecurity.audit_filter_scope', range)}</p>
          )}
        </div>
        <div className="flex w-full flex-wrap gap-2 sm:w-auto">
          <Input
            type="search"
            value={filter.q}
            onChange={(e) => changeFilter({ ...filter, q: e.target.value })}
            placeholder={t('deliverySecurity.audit_filter_hint')}
            className="min-w-0 flex-1 basis-40 sm:w-64"
            aria-label={t('audit.filter_label')}
          />
          <Select
            value={filter.result}
            onValueChange={(result) => changeFilter({ ...filter, result: result as ResultFilter })}
          >
            <SelectTrigger
              className="w-36"
              aria-label={t('deliverySecurity.audit_result_filter')}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {RESULTS.map((value) => (
                <SelectItem key={value} value={value}>
                  {t(`deliverySecurity.audit_result_${value}`)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </CardHeader>

      {audit.data !== undefined && audit.error && (
        <StaleNotice
          error={audit.error}
          subject={t('nav.audit')}
          updatedAt={audit.updatedAt}
          onRetry={() => void audit.reload()}
          retrying={audit.refreshing}
          className="m-4"
        />
      )}

      {audit.data === undefined && audit.error ? (
        <ErrorState
          error={audit.error}
          subject={t('nav.audit')}
          onRetry={() => void audit.reload()}
          retrying={audit.refreshing}
          className="border-0 bg-transparent"
        />
      ) : (
        <>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('deliverySecurity.when')}</TableHead>
                <TableHead>{t('deliverySecurity.who')}</TableHead>
                <TableHead>{t('deliverySecurity.did_what')}</TableHead>
                <TableHead>{t('deliverySecurity.to_what')}</TableHead>
                <TableHead>{t('deliverySecurity.result')}</TableHead>
                <TableHead>{t('deliverySecurity.entry_hash')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.length === 0 ? (
                <TableEmptyRow
                  colSpan={6}
                  message={t(
                    `deliverySecurity.${entries.length ? 'audit_no_match' : 'audit_none'}`,
                  )}
                  loading={audit.data === undefined}
                  action={
                    entries.length > 0 && (
                      <Button size="sm" onClick={() => changeFilter({ q: '', result: 'all' })}>
                        {t('deliverySecurity.audit_clear')}
                      </Button>
                    )
                  }
                />
              ) : (
                paged.rows.map((entry) => (
                  <TableRow key={entry.seq}>
                    <TableCell>
                      <div className="tabular-nums">{utcTimestamp(entry.timestamp_ms)}</div>
                      <div className="text-xs text-ink3">#{entry.seq}</div>
                    </TableCell>
                    <TableCell className="*:wrap-anywhere md:min-w-32">
                      <div>{entry.actor || t('deliverySecurity.not_recorded')}</div>
                      {entry.actor_role && (
                        <div className="text-xs text-ink3">{entry.actor_role}</div>
                      )}
                    </TableCell>
                    <TableCell>
                      {entry.action ? <Name>{entry.action}</Name> : t('deliverySecurity.not_recorded')}
                    </TableCell>
                    <TableCell>
                      {entry.target ? <Name>{entry.target}</Name> : t('deliverySecurity.not_recorded')}
                    </TableCell>
                    <TableCell className="*:wrap-anywhere md:min-w-32">
                      <StatusLabel state={(entry.outcome ?? '').toLowerCase()} />
                      {entry.detail && <div className="text-xs text-ink2">{entry.detail}</div>}
                    </TableCell>
                    <TableCell>
                      {entry.entry_hash ? (
                        <CopyHash
                          rowEnd
                          value={entry.entry_hash}
                          name={t('deliverySecurity.hash_of', { seq: entry.seq })}
                        />
                      ) : (
                        t('deliverySecurity.not_recorded')
                      )}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={filtered.length}
            page={paged.window.page}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            ariaLabel={t('audit.pagination')}
          />
        </>
      )}
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 border-t border-line px-4 py-3 text-sm">
        <div className="flex max-w-2xl text-pretty flex-wrap items-center gap-x-2 text-ink2">
          <span>{t('deliverySecurity.audit_chain', { seq: number(headSeq) })}</span>
          {headHash && (
            <CopyHash value={headHash} name={t('deliverySecurity.hash_of', { seq: headSeq })} />
          )}
        </div>
        <div className="flex gap-2">
          {until !== null && (
            <Button size="sm" onClick={() => showUntil(null)}>
              {t('deliverySecurity.audit_newest')}
            </Button>
          )}
          {audit.data && after > 0 && (
            <Button size="sm" onClick={() => showUntil(after)}>
              {t('deliverySecurity.audit_older')}
            </Button>
          )}
        </div>
      </div>
    </Card>
  );
}
