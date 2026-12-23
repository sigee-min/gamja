import { useState, useSyncExternalStore } from 'react';
import { FormField } from '@/components/shared/FormField';
import { Pager } from '@/components/shared/CursorPager';
import { Name } from '@/components/shared/Name';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { LocalTimeField } from '@/components/user/LocalTimeField';
import { TimeCell } from '@/components/user/TimeCell';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { useResource } from '@/hooks/useResource';
import { ApiError } from '@/lib/api/client';
import { getDenial, listDenials } from '@/lib/api/denials';
import { denialRoute } from '@/lib/denialRoute';
import { t } from '@/lib/i18n';
import { DenialDetail, reasonWord } from './DenialDetail';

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
    <div className="space-y-4">
      {id && (
        <a className="inline-flex min-h-6 items-center text-accent underline phone:min-h-11" href="#/denials">
          {t('userView.recent_denials')}
        </a>
      )}
      {id ? <Lookup key={id} id={id} csrf={csrf} /> : <Recent />}
      <form
        key={id}
        className="flex flex-wrap items-end gap-2 border-t border-line pt-4"
        onSubmit={(event) => {
          event.preventDefault();
          const value = String(new FormData(event.currentTarget).get('id')).trim();
          if (value) window.location.hash = denialRoute(value);
        }}
      >
        <FormField label={t('userView.lookup_id')} className="w-full max-w-md">
          {(field) => (
            <Input {...field} name="id" defaultValue={id ?? ''} maxLength={128} required className="font-code" />
          )}
        </FormField>
        <Button type="submit">{t('userView.look_up')}</Button>
      </form>
    </div>
  );
}

function Lookup({ id, csrf }: { id: string; csrf: string }) {
  const record = useResource(({ signal }) => getDenial(id, signal), [id], { key: id });
  if (record.error instanceof ApiError && record.error.status === 404) {
    return (
      <div role="alert">
        <EmptyState
          title={t('userView.denial_missing')}
          description={t('userView.denial_missing_hint')}
          action={
            <Button loading={record.refreshing} onClick={() => void record.reload()}>
              {t('state.try_again')}
            </Button>
          }
        />
      </div>
    );
  }
  return (
    <ResourceView resource={record} subject={t('userView.denial')}>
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
        className="flex flex-wrap items-end gap-x-3 gap-y-7 pb-5 phone:gap-y-3 phone:pb-0"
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
        <FormField label={t('common.action')}>
          {(field) => <Input {...field} name="action" placeholder="s3:GetObject" />}
        </FormField>
        <FormField label={t('userView.principal_arn')}>
          {(field) => <Input {...field} name="principal_arn" />}
        </FormField>
        <LocalTimeField label={t('userView.since')} name="since_ms" />
        <Button type="submit">{t('userView.apply_filters')}</Button>
        <label className="flex min-h-9 items-center gap-2 phone:min-h-11">
          <input
            type="checkbox"
            className="size-4"
            checked={query.get('own_only') === 'true'}
            onChange={(event) => change('own_only', String(event.target.checked))}
          />
          {t('userView.own_only')}
        </label>
      </form>
      <ResourceView
        resource={page}
        subject={t('nav.denials')}
        isEmpty={(data) => data.items.length === 0 && !data.next_page}
        empty={{ title: t('userView.no_denials'), description: t('userView.no_denials_hint') }}
      >
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState title={t('userView.denials_next_page')} />
          ) : (
            <div className="overflow-hidden rounded-lg border border-line bg-card">
              <Table aria-label={t('nav.denials')}>
                <TableHeader>
                  <TableRow>
                    {['common.action', 'credentials.col_resource', 'userView.reason', 'userView.who', 'userView.time'].map(
                      (h) => (
                        <TableHead key={h}>{t(h)}</TableHead>
                      ),
                    )}
                    <TableHead>{t('userView.request')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.items.map((item) => (
                    <TableRow key={item.request_id}>
                      {/* Below 1280 px a long action breaks, so that the time stays clear of the request. */}
                      <TableCell className="font-semibold max-xl:*:wrap-anywhere!"><Name>{item.action}</Name></TableCell>
                      <TableCell><Name>{item.resource}</Name></TableCell>
                      <TableCell>{reasonWord(item.deny_reason)}</TableCell>
                      <TableCell><Name>{item.principal_arn}</Name></TableCell>
                      <TimeCell ms={item.at_ms} />
                      <TableCell>
                        <a
                          href={denialRoute(item.request_id)}
                          className="font-code inline-flex min-h-6 items-center text-accent underline wrap-anywhere phone:min-h-11"
                        >
                          {item.request_id}
                        </a>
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
        page={query.get('page') ?? undefined}
        next={page.data?.next_page}
        go={(value) => change('page', value ?? '')}
      />
    </>
  );
}
