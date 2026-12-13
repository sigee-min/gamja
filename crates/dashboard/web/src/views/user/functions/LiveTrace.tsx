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
import { Detail, rowStyle, selectStyle } from './Controls';

const traceLimit = 250;
export function LiveTrace({ name, api }: { name: string; api: FunctionClient }) {
  const [events, setEvents] = useState<TraceEvent[]>([]);
  const [type, setType] = useState('');
  const [status, setStatus] = useState('');
  const [connection, setConnection] = useState('Connecting');
  const [warning, setWarning] = useState('');
  const [generation, reconnect] = useState(0);
  const [lookup, open] = useState<InvocationKey>();
  useEffect(() => {
    const stream = traceStream(name);
    stream.onopen = () => setConnection('Live');
    stream.onerror = () =>
      setConnection(stream.readyState === EventSource.CLOSED ? 'Disconnected' : 'Reconnecting');
    stream.addEventListener('resync', () =>
      setWarning('Some events were missed. Check invocation history.'),
    );
    stream.addEventListener('cloudevent', (message) => {
      try {
        const event: TraceEvent = JSON.parse((message as MessageEvent<string>).data);
        if (!event.id || !event.type || !event.data?.status) throw new Error();
        setEvents((rows) =>
          [event, ...rows.filter((row) => row.id !== event.id)].slice(0, traceLimit),
        );
      } catch {
        setWarning('An unreadable event was skipped.');
      }
    });
    return () => stream.close();
  }, [name, generation]);
  const rows = events.filter((e) => e.type.includes(type) && (!status || e.data.status === status));
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          aria-label="Event type"
          placeholder="Filter event type"
          className="max-w-xs"
          value={type}
          onChange={(e) => setType(e.target.value)}
        />
        <select
          aria-label="Event status"
          className={selectStyle}
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          <option value="">All statuses</option>
          {[...new Set([...events.map((e) => e.data.status), status])].filter(Boolean).map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <span className="text-xs text-muted" role="status">
          {connection} · Last {traceLimit} events
        </span>
        {connection === 'Disconnected' && (
          <Button onClick={() => reconnect((n) => n + 1)}>Reconnect</Button>
        )}
      </div>
      {warning && <p role="alert">{warning}</p>}
      {lookup && <Detail api={api} lookup={lookup} close={() => open(undefined)} />}
      {!rows.length && <EmptyState title="Waiting for matching events" />}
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
                Open {request_id}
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
