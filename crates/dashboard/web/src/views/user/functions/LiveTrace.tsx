import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Name } from '@/components/shared/Name';
import { useNotifications } from '@/components/shared/notifications';
import { EmptyState } from '@/components/shared/state';
import {
  traceStream,
  type TraceEvent,
  type FunctionClient,
  type InvocationKey,
} from '@/lib/api/functions';
import { Detail, FunctionSelect, Outcome, outcomeWord } from './Controls';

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
  const { notify } = useNotifications();
  const [generation, reconnect] = useState(0);
  const [lookup, open] = useState<InvocationKey>();
  useEffect(() => {
    const stream = traceStream(name);
    const warn = (key: string) =>
      notify({ key, tone: 'warning', title: t('functions.live_trace'), target: name, note: t(key) });
    stream.onopen = () => setConnection('functions.live');
    stream.onerror = () =>
      setConnection(
        stream.readyState === EventSource.CLOSED
          ? 'functions.disconnected'
          : 'functions.reconnecting',
      );
    stream.addEventListener('resync', () => warn('functions.gap'));
    stream.addEventListener('cloudevent', (message) => {
      try {
        const event: Partial<TraceEvent> | null = JSON.parse((message as MessageEvent<string>).data);
        if (!validTrace(event)) throw new Error();
        setEvents((rows) =>
          [event, ...rows.filter((row) => row.id !== event.id)].slice(0, traceLimit),
        );
      } catch {
        warn('functions.unreadable');
      }
    });
    return () => stream.close();
  }, [name, generation, notify]);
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
              .map((value) => ({ value, label: outcomeWord(value) })),
          ]}
        />
        <span className="text-ink2" role="status">
          {t(connection)} · {t('functions.recent', { count: traceLimit })}
        </span>
        {connection === 'functions.disconnected' && (
          <Button onClick={() => reconnect((n) => n + 1)}>{t('functions.reconnect')}</Button>
        )}
      </div>
      {lookup && <Detail api={api} lookup={lookup} close={() => open(undefined)} />}
      {!rows.length ? (
        <EmptyState
          title={t(connection === 'functions.disconnected' ? 'userView.not_live' : 'functions.waiting')}
          description={t(connection === 'functions.disconnected' ? 'userView.not_live_hint' : 'userView.waiting_hint')}
        />
      ) : (
        <div className="overflow-hidden rounded-lg border border-line bg-card">
          <Table aria-label={t('functions.live_trace')}>
            <TableHeader>
              <TableRow>
                {['functions.event_type', 'common.status', 'functions.function', 'userView.time'].map((h) => (
                  <TableHead key={h}>{t(h)}</TableHead>
                ))}
                <TableHead className="text-right">{t('functions.invocation')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(({ id, type, time, data }) => {
                const { invocation_id: request_id, started_ms, function_name } = data;
                return (
                  <TableRow key={id}>
                    <TableCell><Name>{type}</Name></TableCell>
                    <TableCell>
                      <Outcome status={data.status} />
                      {data.error_type && <span className="block wrap-break-word">{data.error_type}</span>}
                    </TableCell>
                    <TableCell className="wrap-break-word">{function_name}</TableCell>
                    <TableCell className="tabular-nums">
                      {Number.isNaN(Date.parse(time)) ? time : utcTimestamp(Date.parse(time))}
                    </TableCell>
                    <TableCell className="text-right">
                      {request_id && started_ms !== undefined ? (
                        <Button
                          size="sm"
                          onClick={() => open({ function: function_name, request_id, started_ms })}
                        >
                          {t('functions.open', { id: request_id })}
                        </Button>
                      ) : (
                        <span className="font-code">
                          {data.schedule_id ?? data.esm_uuid ?? request_id ?? '-'}
                        </span>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}
