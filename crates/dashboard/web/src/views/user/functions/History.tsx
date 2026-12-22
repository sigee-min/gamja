import { t } from '@/lib/i18n';
import { useState } from 'react';
import { LocalTimeField } from '@/components/user/LocalTimeField';
import { Button } from '@/components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import {
  outcomes,
  type FunctionClient,
  type HistoryFilter,
  type InvocationKey,
} from '@/lib/api/functions';
import { number, utcTimestamp } from '@/lib/format';
import { Detail, FunctionSelect, Outcome, outcomeWord, Pager } from './Controls';

export function History({ name, api }: { name: string; api: FunctionClient }) {
  const [filter, setFilter] = useState<HistoryFilter>({});
  const [page, go] = useState<string>();
  const [lookup, open] = useState<InvocationKey>();
  const result = useResource(({ signal }) => api.history(name, filter, page, signal), [], {
    key: JSON.stringify([filter, page]),
  });
  function apply(change: HistoryFilter) {
    go(undefined);
    open(undefined);
    setFilter({ ...filter, ...change });
  }
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-x-3 gap-y-7 pb-5 phone:gap-y-3 phone:pb-0 text-sm">
        <LocalTimeField
          label={t('functions.from')}
          onChange={(value) => apply({ since_ms: value ? Date.parse(value) : undefined })}
        />
        <LocalTimeField
          label={t('functions.until')}
          onChange={(value) => apply({ until_ms: value ? Date.parse(value) : undefined })}
        />
        <FunctionSelect
          label={t('functions.invocation_status')}
          value={filter.status ?? ''}
          onChange={(value) => apply({ status: outcomes.find((status) => status === value) })}
          options={[
            { value: '', label: t('functions.all_statuses') },
            ...outcomes.map((value) => ({ value, label: outcomeWord(value) })),
          ]}
        />
        <Button loading={result.refreshing} onClick={() => void result.reload()}>
          {t('nav.refresh')}
        </Button>
      </div>
      {lookup && <Detail api={api} lookup={lookup} close={() => open(undefined)} />}
      <ResourceView resource={result} subject={t('functions.history')}>
        {({ invocations }) =>
          !invocations.length ? (
            <EmptyState title={t('functions.no_invocations')} />
          ) : (
            <div className="overflow-hidden rounded-lg border border-line bg-card">
              <Table aria-label={t('functions.history')}>
                <TableHeader>
                  <TableRow>
                    {['userView.started', 'common.status', 'userView.duration', 'userView.error'].map((h) => (
                      <TableHead key={h}>{t(h)}</TableHead>
                    ))}
                    <TableHead className="text-right">{t('functions.invocation')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {invocations.map((row) => (
                    <TableRow key={row.request_id + ':' + row.started_ms}>
                      <TableCell className="tabular-nums">{utcTimestamp(row.started_ms)}</TableCell>
                      <TableCell>
                        <Outcome status={row.status} />
                      </TableCell>
                      <TableCell className="tabular-nums">
                        <span className="block">
                          {t('functions.duration', { ms: number(row.duration_ms) })}
                        </span>
                        <span className="block text-xs text-ink3">
                          {t('functions.attempts', { count: row.attempts })}
                        </span>
                      </TableCell>
                      <TableCell className="wrap-anywhere">{row.error_type ?? '-'}</TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="sm"
                          onClick={() =>
                            open({ function: name, started_ms: row.started_ms, request_id: row.request_id })
                          }
                        >
                          {t('functions.open', { id: row.request_id })}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )
        }
      </ResourceView>
      <Pager
        page={page}
        next={result.data?.next_page}
        go={(value) => {
          open(undefined);
          go(value);
        }}
      />
    </div>
  );
}
