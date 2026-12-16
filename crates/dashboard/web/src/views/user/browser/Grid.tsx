import { putUserTableItem } from '@/lib/api/tables';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { useCursorPage } from '@/hooks/useCursorPage';
import { useResource } from '@/hooks/useResource';
import { buildBranchHeaders, jsonPost, toError } from '@/lib/api/client';
import { runRdbSqlQuery } from '@/lib/api/rdb';
import type { RdbSqlRunnerResult } from '@/lib/types/rdb';
import { RdbSqlRunnerPanel } from '@/components/user/rdb/RdbSqlRunnerPanel';
import { BrowserError } from './BrowserError';
import { CellValue, formatCellValue } from './Cell';
import { page, itemRequest, type Selection, type Cell, type Page } from './source';

function Sql({ selection: { source, collection } }: { selection: Selection }) {
  const [sql, setSql] = useState('');
  const [result, setResult] = useState<RdbSqlRunnerResult | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [running, setRunning] = useState(false);
  const database = collection.container_id;
  async function run() {
    setRunning(true);
    setError(null);
    setResult(null);
    try {
      setResult(
        await runRdbSqlQuery(
          { ...source.target!, database, schema: collection.namespace, sql },
          source.csrf,
        ),
      );
    } catch (e) {
      setError(toError(e));
    } finally {
      setRunning(false);
    }
  }
  return (
    <details>
      <summary className="cursor-pointer">Read-only SQL</summary>
      <RdbSqlRunnerPanel
        database={database}
        sql={sql}
        result={result}
        running={running}
        error={error}
        onChangeSql={setSql}
        onRun={run}
      />
    </details>
  );
}

export function Grid({ selection }: { selection: Selection }) {
  const {
    source: { service },
    collection: c,
  } = selection;
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('');
  const [hidden, hide] = useState<string[]>([]);
  const [selected, select] = useState<Cell[]>();
  const {
    data,
    error,
    refreshing,
    navigation: nav,
    reload,
  } = useCursorPage(query, (cursor, signal) => page(selection, query, cursor, signal), [query]);
  const fields = data?.schema.fields ?? [];
  const visible = fields.map((f, i) => ({ ...f, i })).filter((f) => !hidden.includes(f.name));
  const rows = data?.rows.filter(
    (row) =>
      !filter ||
      row.some((cell) => formatCellValue(cell).toLowerCase().includes(filter.toLowerCase())),
  );
  const keyLabel = service === 'KV' ? 'MATCH pattern' : 'Partition key';
  return (
    <div className="min-w-0 space-y-3 rounded-xl border border-line bg-surface p-4">
      <h2 className="break-all font-semibold">
        {[service, c.container_id, c.namespace, c.name].filter(Boolean).join(' / ')}
      </h2>
      {service === 'RDB' && <Sql selection={selection} />}
      {['Table', 'Vector', 'KV'].includes(service) && (
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            const next = String(new FormData(e.currentTarget).get('query'));
            if (next === query) {
              if (nav.hasPrevious) nav.first();
              else void reload();
            }
            setQuery(next);
          }}
        >
          <Input name="query" aria-label={keyLabel} placeholder={keyLabel + ' (blank to scan)'} />
          <Button type="submit">{service === 'KV' ? 'Scan' : 'Query / Scan'}</Button>
        </form>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Input
          className="min-w-32 flex-1"
          aria-label="Filter this page"
          placeholder="Filter this page"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <details className="relative">
          <summary className="cursor-pointer">Columns</summary>
          <div className="absolute right-0 z-10 max-h-60 overflow-auto rounded border border-line bg-surface p-3 shadow-md">
            {fields.map((f) => (
              <label className="block whitespace-nowrap" key={f.name}>
                <input
                  type="checkbox"
                  checked={!hidden.includes(f.name)}
                  disabled={visible.length === 1 && !hidden.includes(f.name)}
                  onChange={(e) =>
                    hide(
                      e.target.checked ? hidden.filter((x) => x !== f.name) : [...hidden, f.name],
                    )
                  }
                />{' '}
                {f.name}
              </label>
            ))}
          </div>
        </details>
        <Button size="sm" onClick={() => void reload()} loading={refreshing}>
          Refresh
        </Button>
      </div>
      {error && <BrowserError error={error} />}
      {error && data && <p>Showing the last successful page.</p>}
      {data?.schema.notice && <p>{data.schema.notice}</p>}
      {data?.truncated && <p>Response truncated.</p>}
      {data && (
        <div className="overflow-x-auto">
          <table aria-label="Collection rows" className="w-full text-left text-xs">
            <thead className="bg-canvas">
              <tr>
                <th className="p-2">Item</th>
                {visible.map((f) => (
                  <th key={f.name} className="p-2">
                    {f.name}
                    <span className="block font-normal text-muted">{f.data_type}</span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {rows?.map((row, i) => (
                <tr key={i} className="hover:bg-soft">
                  <td>
                    <Button size="sm" variant="ghost" onClick={() => select(row)}>
                      View
                    </Button>
                  </td>
                  {visible.map(({ name, i }) => (
                    <td key={name} className="max-w-72 truncate p-2">
                      <CellValue value={row[i]} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          {!rows?.length && data.schema.paging_supported && (
            <p className="p-4 text-muted">No matching rows on this page.</p>
          )}
        </div>
      )}
      <div className="flex items-center justify-end gap-2">
        <Button size="sm" disabled={!nav.hasPrevious} onClick={nav.previous}>
          Previous
        </Button>
        Page {nav.page}
        <Button size="sm" disabled={!nav.canAdvance} onClick={nav.next}>
          Next
        </Button>
      </div>
      {selected && (
        <Detail
          selection={selection}
          row={selected}
          fields={fields}
          saved={() => {
            select(undefined);
            void reload();
          }}
          close={() => select(undefined)}
        />
      )}
    </div>
  );
}

function Detail({
  selection,
  row,
  fields,
  close,
  saved,
}: {
  selection: Selection;
  row: Cell[];
  fields: Page['schema']['fields'];
  close: () => void;
  saved: () => void;
}) {
  const [cursor, setCursor] = useState<string>();
  const [message, setMessage] = useState('');
  const { url, body } = itemRequest(selection, fields, row, cursor);
  const { data, error, refreshing } = useResource(
    ({ signal }) =>
      jsonPost<{ item: Cell[] | null }>(url, body, selection.source.csrf, {
        signal,
        timeoutMs: 16000,
        branchName: selection.source.branchName,
      }),
    [cursor],
    { key: cursor },
  );
  const kv = selection.source.service === 'KV';
  const names = kv
    ? ['type', 'ttl_ms', 'values', 'next_cursor', 'truncated']
    : fields.map((f) => f.name);
  const next = kv && data?.item?.[3];
  const item =
    data?.item &&
    Object.fromEntries(
      data.item.map((cell, i) => [names[i], cell.type === 'null' ? null : cell.value]),
    );
  if (kv && item) item.key = row[0];
  const json = JSON.stringify(item, null, 2);
  const quote = (s: string) => "'" + s.replaceAll("'", "'\\''") + "'";
  const cli =
    'curl -H ' +
    Object.entries(buildBranchHeaders(selection.source.branchName))
      .map(([name, value]) => quote(`${name}: ${value}`) + ' -H ')
      .join('') +
    quote('Origin: ' + window.location.origin) +
    ' --cookie "$CONSOLE_COOKIE" -H "X-CSRF-Token: $CSRF_TOKEN" --json ' +
    quote(JSON.stringify(body)) +
    ' ' +
    quote(window.location.origin + url);
  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setMessage('Copied');
    } catch {
      setMessage('Clipboard unavailable');
    }
  }
  return (
    <Sheet
      open
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      <SheetContent>
        <SheetHeader>
          <SheetTitle>Item details</SheetTitle>
          <SheetDescription>{selection.collection.name}</SheetDescription>
        </SheetHeader>
        <SheetBody className="space-y-3">
          {refreshing && <p>Loading…</p>}
          {error && <BrowserError error={error} />}
          {data?.item === null && <p>Item no longer exists.</p>}
          {item && (
            <>
              <div className="flex gap-2">
                <Button onClick={() => void copy(json)}>Copy JSON</Button>
                <Button onClick={() => void copy(cli)}>Copy CLI request</Button>
              </div>
              <p role="status">{message}</p>
              <pre className="whitespace-pre-wrap break-all rounded bg-canvas p-3 text-xs">
                {json}
              </pre>
              {selection.source.branchName && !!item.item && (
                <BranchEditor selection={selection} value={item.item} saved={saved} />
              )}
              {next && next.type === 'string' && (
                <Button onClick={() => setCursor(next.value)}>More values</Button>
              )}
            </>
          )}
        </SheetBody>
      </SheetContent>
    </Sheet>
  );
}

function BranchEditor({
  selection,
  value,
  saved,
}: {
  selection: Selection;
  value: unknown;
  saved: () => void;
}) {
  const [error, setError] = useState<Error>();
  const [busy, setBusy] = useState(false);
  const { branchName, csrf } = selection.source;
  return (
    <form
      className="space-y-2"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!branchName || busy) return;
        setBusy(true);
        try {
          const item = JSON.parse(String(new FormData(e.currentTarget).get('item')));
          await putUserTableItem(selection.collection.container_id, item, csrf, { branchName });
          saved();
        } catch (e) {
          setError(toError(e));
          setBusy(false);
        }
      }}
    >
      <label>
        Branch item (DynamoDB JSON)
        <textarea
          className="w-full rounded border border-line bg-canvas p-2 font-mono text-xs"
          name="item"
          rows={12}
          required
          defaultValue={JSON.stringify(value, null, 2)}
        />
      </label>
      {error && <BrowserError error={error} />}
      <Button type="submit" disabled={busy}>
        Save to branch
      </Button>
    </form>
  );
}
