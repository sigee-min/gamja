import { ApiError } from '@/lib/api/client';
import { useState, useSyncExternalStore } from 'react';
import { ResourceView } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useResource } from '@/hooks/useResource';
import { getDenial, listDenials } from '@/lib/api/denials';
import { denialRoute } from '@/lib/denialRoute';
import { t } from '@/lib/i18n';
import { DenialDetail } from './DenialDetail';

function subscribe(onChange: () => void) {
  window.addEventListener('hashchange', onChange);
  return () => window.removeEventListener('hashchange', onChange);
}
function selectedId() {
  return new URLSearchParams(window.location.hash.split('?')[1]).get('request_id');
}

export default function AccessDenialsView({ csrf }: { csrf: string }) {
  const id = useSyncExternalStore(subscribe, selectedId);
  return (
    <section className="space-y-4 rounded-xl border border-line bg-surface p-4 text-sm text-ink">
      <form
        key={id}
        className="flex flex-wrap items-end gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          const value = String(new FormData(event.currentTarget).get('id')).trim();
          if (value) window.location.hash = denialRoute(value);
        }}
      >
        <label className="grow">
          Request ID
          <Input name="id" defaultValue={id ?? ''} maxLength={128} required />
        </label>
        <Button type="submit">Look up</Button>
        {id && (
          <a className="p-2 underline" href="#/denials">
            Recent denials
          </a>
        )}
      </form>
      {id ? <Lookup key={id} id={id} csrf={csrf} /> : <Recent />}
    </section>
  );
}

function Lookup({ id, csrf }: { id: string; csrf: string }) {
  const record = useResource(({ signal }) => getDenial(id, signal), [id], { key: id });
  if (record.error instanceof ApiError && record.error.status === 404) {
    return (
      <div role="alert">
        Denial not found.{' '}
        <Button
          variant="secondary"
          loading={record.refreshing}
          onClick={() => void record.reload()}
        >
          Try again
        </Button>
      </div>
    );
  }
  return (
    <ResourceView resource={record} subject="Access denial">
      {(data) => <DenialDetail record={data} csrf={csrf} />}
    </ResourceView>
  );
}

function Recent() {
  const [query, setQuery] = useState(() => new URLSearchParams({ own_only: 'true', limit: '25' }));
  const page = useResource(({ signal }) => listDenials(query, signal), [query], {
    key: query.toString(),
  });
  function change(field: string, value: string) {
    const next = new URLSearchParams(query);
    if (field !== 'page') next.delete('page');
    if (value) next.set(field, value);
    else next.delete(field);
    setQuery(next);
  }
  return (
    <>
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          const values = new FormData(event.currentTarget);
          const next = new URLSearchParams(query);
          next.delete('page');
          for (const key of ['principal_arn', 'action', 'since_ms']) {
            const value = String(values.get(key)).trim();
            if (value)
              next.set(
                key,
                key === 'since_ms' ? String(Math.max(0, new Date(value).getTime())) : value,
              );
            else next.delete(key);
          }
          setQuery(next);
        }}
      >
        <label className="flex items-center gap-2 py-2">
          <input
            type="checkbox"
            checked={query.get('own_only') === 'true'}
            onChange={(event) => change('own_only', String(event.target.checked))}
          />
          Only my denials
        </label>
        <label>
          Principal ARN
          <Input name="principal_arn" />
        </label>
        <label>
          Action
          <Input name="action" />
        </label>
        <label>
          Since (local time)
          <Input type="datetime-local" name="since_ms" />
        </label>
        <Button type="submit" variant="secondary">
          Apply filters
        </Button>
      </form>
      <ResourceView
        resource={page}
        subject={t('nav.denials')}
        isEmpty={(data) => data.items.length === 0 && !data.next_page}
        empty={{ title: 'No access denials' }}
      >
        {(data) => (
          <>
            <ul className="divide-y divide-line">
              {data.items.map((item) => (
                <li key={item.request_id}>
                  <a
                    href={denialRoute(item.request_id)}
                    className="grid gap-1 break-all p-3 hover:bg-soft sm:grid-cols-2"
                  >
                    <strong>{item.action}</strong>
                    <span>{item.resource}</span>
                    <span>{item.principal_arn}</span>
                    <time>{new Date(item.at_ms).toLocaleString()}</time>
                    <span className="font-code text-xs underline">{item.request_id}</span>
                  </a>
                </li>
              ))}
            </ul>
            {data.next_page && (
              <Button onClick={() => change('page', data.next_page!)}>Next page</Button>
            )}
          </>
        )}
      </ResourceView>
      {query.has('page') && (
        <Button variant="secondary" onClick={() => change('page', '')}>
          First page
        </Button>
      )}
    </>
  );
}
