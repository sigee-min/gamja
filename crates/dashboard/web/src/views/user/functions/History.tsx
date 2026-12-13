import { t } from '@/lib/i18n';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import {
  outcomes,
  type FunctionClient,
  type HistoryFilter,
  type InvocationKey,
} from '@/lib/api/functions';
import { Detail, Pager, rowStyle, FunctionSelect } from './Controls';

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
      <div className="flex flex-wrap items-end gap-3 text-xs">
        <label>
          {t('functions.from')}
          <Input
            type="datetime-local"
            onChange={(e) =>
              apply({ since_ms: e.target.value ? Date.parse(e.target.value) : undefined })
            }
          />
        </label>
        <label>
          {t('functions.until')}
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
            ...outcomes.map((value) => ({ value, label: value })),
          ]}
        />
        <Button loading={result.refreshing} onClick={() => void result.reload()}>
          {t('nav.refresh')}
        </Button>
      </div>
      {lookup && <Detail api={api} lookup={lookup} close={() => open(undefined)} />}
      <ResourceView resource={result} subject={t('functions.history')}>
        {({ invocations, next_page }) => (
          <>
            {!invocations.length && <EmptyState title={t('functions.no_invocations')} />}
            {invocations.map((row) => (
              <div className={rowStyle} key={row.request_id + ':' + row.started_ms}>
                <time>{new Date(row.started_ms).toLocaleString()}</time>
                <strong>{row.status}</strong>
                <span>{t('functions.attempts', { count: row.attempts })}</span>
                <span>{t('functions.duration', { ms: row.duration_ms })}</span>
                {row.error_type && <span className="text-danger">{row.error_type}</span>}
                <Button
                  size="sm"
                  onClick={() =>
                    open({ function: name, started_ms: row.started_ms, request_id: row.request_id })
                  }
                >
                  {t('functions.open', { id: row.request_id })}
                </Button>
              </div>
            ))}
            <Pager
              page={page}
              next={next_page}
              go={(value) => {
                open(undefined);
                go(value);
              }}
            />
          </>
        )}
      </ResourceView>
    </div>
  );
}
