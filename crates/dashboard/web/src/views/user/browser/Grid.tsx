import { useState } from 'react';
import { CommandBlock } from '@/components/shared/CommandBlock';
import { RdbSqlRunnerPanel } from '@/components/user/rdb/RdbSqlRunnerPanel';
import { Button } from '@/components/ui/button';
import { useNotifications } from '@/components/shared/notifications';
import { ErrorState, SkeletonLines, StaleNotice } from '@/components/shared/state';
import { FormField } from '@/components/shared/FormField';
import { Input } from '@/components/ui/input';
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { useCursorPage } from '@/hooks/useCursorPage';
import { useResource } from '@/hooks/useResource';
import { jsonPost } from '@/lib/api/client';
import { runRdbSqlQuery } from '@/lib/api/rdb';
import { getUserTables, putUserTableItem } from '@/lib/api/tables';
import { t } from '@/lib/i18n';
import type { RdbSqlRunnerResult } from '@/lib/types/rdb';
import { CellValue, formatCellValue } from './Cell';
import { collectionName, isTableRow, itemRequest, page, rowCommand, type Cell, type Page, type Selection } from './source';

const summary =
  'inline-flex min-h-9 cursor-pointer items-center rounded-md border border-control px-3 font-medium hover:bg-sunk phone:min-h-11';

function Sql({ selection: { source, collection } }: { selection: Selection }) {
  const [sql, setSql] = useState('');
  const [result, setResult] = useState<RdbSqlRunnerResult | null>(null);
  const [running, setRunning] = useState(false);
  const { failed } = useNotifications();
  async function run() {
    const operation = { action: t('userView.sql_run'), target: collection.container_id, reads: true };
    setRunning(true);
    setResult(null);
    try {
      setResult(await runRdbSqlQuery({ ...source.target!, database: collection.container_id, schema: collection.namespace, sql }, source.csrf));
    } catch (e) {
      failed(operation, e);
    } finally {
      setRunning(false);
    }
  }
  return (
    <details>
      <summary className={summary}>{t('userView.sql')}</summary>
      <RdbSqlRunnerPanel database={collection.container_id} sql={sql} result={result} running={running} onChangeSql={setSql} onRun={run} />
    </details>
  );
}

export function Grid({ selection }: { selection: Selection }) {
  const { source: { service }, collection: c } = selection;
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('');
  const [hidden, hide] = useState<string[]>([]);
  const [selected, select] = useState<Cell[]>();
  const { data, error, updatedAt, refreshing, navigation: nav, reload } = useCursorPage(
    query,
    (cursor, signal) => page(selection, query, cursor, signal),
    [query],
  );
  const fields = data?.schema.fields ?? [];
  const visible = fields.map((f, i) => ({ ...f, i })).filter((f) => !hidden.includes(f.name));
  const needle = filter.toLowerCase();
  const rows = data?.rows.filter((row) => !needle || row.some((cell) => formatCellValue(cell).toLowerCase().includes(needle)));
  const path = [service, c.container_id, c.namespace, collectionName(c)].filter(Boolean).join(' / ');
  const keyLabel = t(service === 'KV' ? 'userView.match_pattern' : 'userView.partition_key');
  return (
    <div className="min-w-0 space-y-3 rounded-lg border border-line bg-card py-4 *:mx-4">
      <h2 className="text-base font-semibold wrap-anywhere">{path}</h2>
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
          <Input name="query" aria-label={keyLabel} placeholder={t('userView.blank_reads_all', { field: keyLabel })} />
          <Button type="submit">{t(service === 'KV' ? 'userView.scan' : 'userView.query')}</Button>
        </form>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Input className="min-w-40 flex-1" aria-label={t('userView.filter_page')} placeholder={t('userView.filter_page')} value={filter} onChange={(e) => setFilter(e.target.value)} />
        <details className="relative">
          <summary className={summary}>{t('userView.columns')}</summary>
          <div className="absolute right-0 z-10 mt-1 max-h-60 overflow-auto rounded-md border border-line bg-card py-1 shadow-float">
            {fields.map((f) => (
              <label className="flex min-h-8 items-center gap-2 px-3 whitespace-nowrap hover:bg-sunk phone:min-h-11" key={f.name}>
                <input
                  type="checkbox"
                  checked={!hidden.includes(f.name)}
                  disabled={visible.length === 1 && !hidden.includes(f.name)}
                  onChange={(e) => hide(e.target.checked ? hidden.filter((x) => x !== f.name) : [...hidden, f.name])}
                />
                {f.name}
              </label>
            ))}
          </div>
        </details>
        <Button onClick={() => void reload()} loading={refreshing}>{t('nav.refresh')}</Button>
      </div>
      {error && data && <StaleNotice error={error} subject={path} updatedAt={updatedAt} onRetry={reload} retrying={refreshing} />}
      {error && !data && <ErrorState error={error} subject={path} onRetry={reload} retrying={refreshing} />}
      {data?.schema.notice && <p>{data.schema.notice}</p>}
      {data?.truncated && <p className="font-semibold text-warn">{t('userView.page_truncated')}</p>}
      {!data && !error && <SkeletonLines lines={6} />}
      {data && (
        <div className="!mx-0 border-y border-line">
          <Table aria-label={t('userView.rows_of', { path })}>
            <TableHeader>
              <TableRow>
                {visible.map((f) => (
                  <TableHead key={f.name} className="h-auto py-2 text-ink">
                    {f.name} <span className="block font-normal text-ink3">{f.data_type}</span>
                  </TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows?.map((row, i) => (
                <TableRow key={i}>
                  {visible.map(({ name, i }, column) => (
                    <TableCell key={name} className="max-w-72">
                      {column ? (
                        <div className="line-clamp-3"><CellValue value={row[i]} /></div>
                      ) : (
                        <button type="button" className="text-accent underline" onClick={() => select(row)}>
                          <CellValue value={row[i]} />
                        </button>
                      )}
                    </TableCell>
                  ))}
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!rows?.length && data.schema.paging_supported && (
            <p className="p-4 text-ink3">{t(needle ? 'userView.no_match' : 'userView.no_rows')}</p>
          )}
        </div>
      )}
      <div className="flex flex-wrap items-center justify-end gap-2">
        <span className="tabular-nums">{t('pagination.page', { page: nav.page })}</span>
        <Button disabled={!nav.hasPrevious} onClick={nav.previous}>{t('pagination.prev')}</Button>
        <Button disabled={!nav.canAdvance} onClick={nav.next}>{t('pagination.next')}</Button>
      </div>
      {selected && <Detail selection={selection} row={selected} fields={fields} saved={() => { select(undefined); void reload(); }} close={() => select(undefined)} />}
    </div>
  );
}

function Detail({ selection, row, fields, close, saved }: {
  selection: Selection;
  row: Cell[];
  fields: Page['schema']['fields'];
  close: () => void;
  saved: () => void;
}) {
  const [cursor, setCursor] = useState<string>();
  const { url, body } = itemRequest(selection, fields, row, cursor);
  const { data, error, refreshing, reload } = useResource(
    ({ signal }) => jsonPost<{ item: Cell[] | null }>(url, body, selection.source.csrf, { signal, timeoutMs: 16000, branchName: selection.source.branchName }),
    [cursor],
    { key: cursor },
  );
  const kv = selection.source.service === 'KV';
  const names = kv ? ['type', 'ttl_ms', 'values', 'next_cursor', 'truncated'] : fields.map((f) => f.name);
  const next = kv && data?.item?.[3];
  const item = data?.item && Object.fromEntries(data.item.map((cell, i) => [names[i], cell.type === 'null' ? null : cell.value]));
  if (kv && item) item.key = row[0];
  const json = JSON.stringify(item, null, 2);
  return (
    <Sheet open onOpenChange={(open) => { if (!open) close(); }}>
      <SheetContent>
        <SheetHeader>
          <SheetTitle className="wrap-anywhere">{formatCellValue(row[0])}</SheetTitle>
          <SheetDescription>{t('userView.item_in', { name: `${selection.collection.container_id} / ${collectionName(selection.collection)}` })}</SheetDescription>
        </SheetHeader>
        <SheetBody className="space-y-4 text-sm">
          {refreshing && !item && <SkeletonLines lines={6} />}
          {error && <ErrorState error={error} subject={collectionName(selection.collection)} onRetry={reload} retrying={refreshing} />}
          {data?.item === null && <p>{t('userView.item_gone')}</p>}
          {item && (
            <>
              <CommandBlock label={t('userView.item_json')} copyLabel={t('userView.copy_json')} text={json} />
              {next && next.type === 'string' && <Button onClick={() => setCursor(next.value)}>{t('userView.more_values')}</Button>}
              {selection.source.branchName && !!item.item && <BranchEditor selection={selection} value={item.item} saved={saved} />}
              {(selection.source.service === 'S3' || isTableRow(selection)) && <RowCommand selection={selection} fields={fields} row={row} />}
            </>
          )}
        </SheetBody>
      </SheetContent>
    </Sheet>
  );
}

/** Reads the row in a terminal. KV and RDB have no service that takes a key from the Credentials page. */
function RowCommand({ selection, fields, row }: { selection: Selection; fields: Page['schema']['fields']; row: Cell[] }) {
  const s3 = selection.source.service === 'S3';
  const label = t(s3 ? 'userView.download_command' : 'userView.read_command');
  const { data, error, reload } = useResource(({ signal }) => (s3 ? Promise.resolve([]) : getUserTables({ signal }).then((r) => r.tables)), []);
  if (error) return <ErrorState error={error} subject={label} onRetry={reload} />;
  if (!data) return <SkeletonLines lines={2} />;
  const command = rowCommand(selection, fields, row, data);
  if (!command) return <p className="text-ink2">{t('userView.no_command')}</p>;
  return (
    <div className="space-y-2">
      <p className="text-ink2">{t('userView.command_key', { scope: t(s3 ? 'userView.scope_s3' : 'userView.scope_dynamodb') })}</p>
      <a className="inline-flex min-h-6 items-center text-accent underline phone:min-h-11" href="#/credentials">{t('userView.open_credentials')}</a>
      <CommandBlock label={label} copyLabel={t('userView.copy_command')} text={command} />
    </div>
  );
}

function BranchEditor({ selection, value, saved }: { selection: Selection; value: unknown; saved: () => void }) {
  const [error, setError] = useState<string>();
  const { done, failed } = useNotifications();
  const [busy, setBusy] = useState(false);
  const { branchName, csrf } = selection.source;
  return (
    <form
      className="space-y-2"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!branchName || busy) return;
        let item;
        try {
          item = JSON.parse(String(new FormData(e.currentTarget).get('item')));
        } catch (err) {
          setError((err as Error).message);
          return;
        }
        setError(undefined);
        setBusy(true);
        const operation = { action: t('userView.save_to_branch'), target: selection.collection.container_id };
        try {
          await putUserTableItem(selection.collection.container_id, item, csrf, { branchName });
          done(operation);
          saved();
        } catch (err) {
          failed(operation, err);
          setBusy(false);
        }
      }}
    >
      <FormField label={t('userView.branch_item')} error={error}>
        {(field) => (
          <textarea {...field} className="font-code w-full rounded-md border border-control bg-card p-3 text-sm phone:text-base" name="item" rows={12} required defaultValue={JSON.stringify(value, null, 2)} />
        )}
      </FormField>
      <Button type="submit" variant="primary" loading={busy}>{t('userView.save_to_branch')}</Button>
    </form>
  );
}
