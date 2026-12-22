import { t } from '@/lib/i18n';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import {
  outcomes,
  type FunctionClient,
  type HistoryFilter,
  type InvocationKey,
} from '@/lib/api/functions';
import { number } from '@/lib/format';
import { localTime } from '../localTime';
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
      <div className="flex flex-wrap items-end gap-3 text-sm">
        <label className="space-y-1">
          <span className="block">{t('functions.from')}</span>
          <Input
            type="datetime-local"
            onChange={(e) =>
              apply({ since_ms: e.target.value ? Date.parse(e.target.value) : undefined })
            }
          />
        </label>
        <label className="space-y-1">
          <span className="block">{t('functions.until')}</span>
          <Input
            type="datetime-local"
            onChange={(e) =>
              apply({ until_ms: e.target.value ? Date.parse(e.target.value) : undefined })
            }
          />
        </label>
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
                      <TableCell className="tabular-nums">{localTime(row.started_ms)}</TableCell>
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
