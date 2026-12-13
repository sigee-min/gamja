import { t } from '@/lib/i18n';
import { Button } from '@/components/ui/button';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import type { FunctionClient, InvocationKey } from '@/lib/api/functions';
import {
  Select,
  SelectTrigger,
  SelectValue,
  SelectContent,
  SelectItem,
} from '@/components/ui/select';

export function FunctionSelect({
  label,
  value,
  options,
  onChange,
  disabled,
}: {
  label: string;
  value: string;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
  disabled?: boolean;
}) {
  // Radix reserves the empty string. Prefix every value so reset options cannot collide with data.
  const prefix = 'v:';
  return (
    <Select
      value={prefix + value}
      onValueChange={(key) => onChange(key.slice(prefix.length))}
      disabled={disabled}
    >
      <SelectTrigger className="w-auto max-w-full" aria-label={label}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {options.map((item) => (
          <SelectItem key={item.value} value={prefix + item.value}>
            {item.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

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
      {page && <Button onClick={() => go()}>{t('pagination.first')}</Button>}
      {next && <Button onClick={() => go(next)}>{t('pagination.next')}</Button>}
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
    <section
      className="rounded-lg border border-line bg-soft p-3"
      aria-label={t('functions.details')}
    >
      <header className="flex items-center justify-between gap-2">
        <strong>{t('functions.details')}</strong>
        <Button onClick={close}>{t('common.close')}</Button>
      </header>
      <ResourceView resource={result} subject={t('functions.invocation')}>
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
              title={t('functions.missing')}
              action={<Button onClick={() => void result.reload()}>{t('state.retry')}</Button>}
            />
          )
        }
      </ResourceView>
    </section>
  );
}
