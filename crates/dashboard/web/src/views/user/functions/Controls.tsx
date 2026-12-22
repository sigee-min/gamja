import { useEffect, useRef } from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { Facts } from '@/components/user/Facts';
import { t } from '@/lib/i18n';
import { Button } from '@/components/ui/button';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import type { FunctionClient, InvocationKey } from '@/lib/api/functions';
import { number } from '@/lib/format';
import { localTime } from '../localTime';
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

const TONES: Record<string, string> = {
  succeeded: 'ok',
  retrying: 'pending',
  failed: 'failed',
  deadlettered: 'failed',
};

/** The word for an outcome; states this console does not know keep the name of the server. */
export const outcomeWord = (status: string) => t(`userView.outcome_${status.toLowerCase()}`, status);

export const Outcome = ({ status }: { status: string }) => (
  <StatusLabel state={TONES[status.toLowerCase()] ?? 'info'} label={outcomeWord(status)} />
);

export { Pager } from '@/components/shared/CursorPager';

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
  // The list below can be long: bring the details to the reader, and go back to the row after.
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    const origin = document.activeElement;
    heading.current?.focus();
    return () => {
      if (origin instanceof HTMLElement && origin.isConnected) origin.focus();
    };
  }, []);
  return (
    <section
      className="space-y-3 rounded-lg border border-accent bg-card p-4"
      aria-label={t('functions.details')}
    >
      <header className="flex items-center justify-between gap-2">
        <h2 ref={heading} tabIndex={-1} className="text-base font-semibold wrap-anywhere">
          {t('functions.details')}
        </h2>
        <Button onClick={close}>{t('common.close')}</Button>
      </header>
      <ResourceView resource={result} subject={t('functions.invocation')}>
        {(record) =>
          record ? (
            <>
              <Outcome status={record.status} />
              <Facts
                items={[
                  [t('functions.function'), record.function_name],
                  [t('userView.started'), localTime(record.started_ms)],
                  [
                    t('userView.duration'),
                    `${t('functions.duration', { ms: number(record.duration_ms) })} · ${t('functions.attempts', { count: record.attempts })}`,
                  ],
                  [t('userView.error'), record.error_type ?? '-'],
                  [
                    t('userView.invoked_by'),
                    typeof record.source === 'string' ? record.source : JSON.stringify(record.source),
                    true,
                  ],
                  [t('userView.invocation_id'), record.request_id, true],
                  [t('userView.payload_digest'), record.payload_digest, true],
                ]}
              />
            </>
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
