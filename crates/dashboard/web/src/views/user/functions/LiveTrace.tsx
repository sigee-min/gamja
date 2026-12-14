import { t } from '@/lib/i18n';
import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { EmptyState } from '@/components/shared/state';
import {
  traceStream,
  type TraceEvent,
  type FunctionClient,
  type InvocationKey,
} from '@/lib/api/functions';
import { Detail, rowStyle, FunctionSelect } from './Controls';

const traceLimit = 250;

function validTrace(event: Partial<TraceEvent> | null): event is TraceEvent {
  if (!event?.data) return false;
  const { data } = event;
  const required = [event.id, event.type, event.time, data.function_name, data.status];
  const optional = [data.invocation_id, data.schedule_id, data.esm_uuid, data.error_type];
  return (
    required.every((field) => typeof field === 'string' && field.length > 0) &&
    optional.every((field) => field === undefined || typeof field === 'string') &&
    (data.started_ms === undefined ||
      (Number.isSafeInteger(data.started_ms) && data.started_ms >= 0))
  );
}

export function LiveTrace({ name, api }: { name: string; api: FunctionClient }) {
  const [events, setEvents] = useState<TraceEvent[]>([]);
  const [type, setType] = useState('');
  const [status, setStatus] = useState('');
  const [connection, setConnection] = useState('functions.connecting');
  const [warning, setWarning] = useState('');
  const [generation, reconnect] = useState(0);
  const [lookup, open] = useState<InvocationKey>();
  useEffect(() => {
    const stream = traceStream(name);
    stream.onopen = () => setConnection('functions.live');
    stream.onerror = () =>
      setConnection(
        stream.readyState === EventSource.CLOSED
          ? 'functions.disconnected'
          : 'functions.reconnecting',
      );
    stream.addEventListener('resync', () => setWarning('functions.gap'));
    stream.addEventListener('cloudevent', (message) => {
      try {
        const event: Partial<TraceEvent> | null = JSON.parse((message as MessageEvent<string>).data);
        if (!validTrace(event)) throw new Error();
        setEvents((rows) =>
          [event, ...rows.filter((row) => row.id !== event.id)].slice(0, traceLimit),
        );
      } catch {
        setWarning('functions.unreadable');
      }
    });
    return () => stream.close();
  }, [name, generation]);
  const rows = events.filter((e) => e.type.includes(type) && (!status || e.data.status === status));
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          aria-label={t('functions.event_type')}
          placeholder={t('functions.filter_type')}
          className="max-w-xs"
          value={type}
          onChange={(e) => setType(e.target.value)}
        />
        <FunctionSelect
          label={t('functions.event_status')}
          value={status}
          onChange={setStatus}
          options={[
            { value: '', label: t('functions.all_statuses') },
            ...[...new Set([...events.map((e) => e.data.status), status])]
              .filter(Boolean)
              .map((value) => ({ value, label: value })),
          ]}
        />
        <span className="text-xs text-muted" role="status">
          {t(connection)} · {t('functions.recent', { count: traceLimit })}
        </span>
        {connection === 'functions.disconnected' && (
          <Button onClick={() => reconnect((n) => n + 1)}>{t('functions.reconnect')}</Button>
        )}
      </div>
      {warning && <p role="alert">{t(warning)}</p>}
      {lookup && <Detail api={api} lookup={lookup} close={() => open(undefined)} />}
      {!rows.length && <EmptyState title={t('functions.waiting')} />}
      {rows.map(({ id, type, time, data }) => {
        const { invocation_id: request_id, started_ms, function_name } = data;
        return (
          <div key={id} className={rowStyle}>
            <time className="text-muted">{time}</time>
            <strong>{function_name}</strong>
            <span className="font-code break-all">{type}</span>
            <span>{data.status}</span>
            {data.error_type}
            {request_id && started_ms !== undefined ? (
              <Button
                size="sm"
                onClick={() => open({ function: function_name, request_id, started_ms })}
              >
                {t('functions.open', { id: request_id })}
              </Button>
            ) : (
              <span>{data.schedule_id ?? data.esm_uuid ?? request_id}</span>
            )}
          </div>
        );
      })}
    </div>
  );
}
