import { Button } from '@/components/ui/button';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import type { FunctionClient, InvocationKey } from '@/lib/api/functions';

export const selectStyle = 'h-8 max-w-full rounded-lg border border-line bg-surface px-2 text-sm';
export const rowStyle = 'flex flex-wrap items-center gap-3 border-b border-line px-3 py-3 text-xs';

export function Pager({
  page,
  next,
  go,
}: {
  page?: string;
  next?: string;
  go: (value?: string) => void;
}) {
  return page || next ? (
    <div className="flex gap-2">
      {page && <Button onClick={() => go()}>First page</Button>}
      {next && <Button onClick={() => go(next)}>Next page</Button>}
    </div>
  ) : null;
}

export function Detail({
  api,
  lookup,
  close,
}: {
  api: FunctionClient;
  lookup: InvocationKey;
  close: () => void;
}) {
  const result = useResource(({ signal }) => api.invocation(lookup, signal), [], {
    key: JSON.stringify(lookup),
  });
  return (
    <section className="rounded-lg border border-line bg-soft p-3" aria-label="Invocation details">
      <header className="flex items-center justify-between gap-2">
        <strong>Invocation details</strong>
        <Button onClick={close}>Close</Button>
      </header>
      <ResourceView resource={result} subject="Invocation">
        {(record) =>
          record ? (
            <dl className="mt-2 grid gap-2 text-xs sm:grid-cols-2">
              {Object.entries(record).map(([field, value]) => (
                <div key={field}>
                  <dt className="text-muted">{field.replaceAll('_', ' ')}</dt>
                  <dd className="break-all font-code">
                    {typeof value === 'object' ? JSON.stringify(value) : value}
                  </dd>
                </div>
              ))}
            </dl>
          ) : (
            <EmptyState
              title="Invocation not found"
              action={<Button onClick={() => void result.reload()}>Retry</Button>}
            />
          )
        }
      </ResourceView>
    </section>
  );
}
