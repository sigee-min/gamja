import { StackWorkspace, type Picker } from './StackWorkspace';
import { useState, useEffect } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useResource } from '@/hooks/useResource';
import { BrowserError } from './BrowserError';
import {
  services,
  containers,
  collections,
  type Container,
  type Source,
  type Selection,
  type Collection,
} from './source';
import { BucketTools } from './BucketTools';
import type { Locale } from '@/lib/types';
import { Grid } from './Grid';
import type { RdbTargetInput } from '@/lib/types/rdb';

type Props = { locale: Locale; csrf: string; bucket: string | null; table: string | null };
type TreeProps = {
  picker?: Picker;
  current?: Selection;
  source: Source;
  search: string;
  initial: string | null;
  select: (s: Selection) => void;
};
const node =
  'flex items-center gap-1 text-left w-full rounded px-2 py-1.5 hover:bg-soft break-all aria-current:bg-soft aria-current:font-semibold';
function Disclosure({ open }: { open: boolean }) {
  const Icon = open ? ChevronDown : ChevronRight;
  return <Icon aria-hidden className="h-3.5 w-3.5 shrink-0 text-muted" />;
}

function label(c: Collection) {
  return c.namespace ? c.namespace + '.' + c.name : c.name;
}
// An explicit global search can expand hundreds of containers. Keep the
// outstanding list calls bounded, and retire queued work on navigation.
function collectionQueue() {
  const pending: (() => void)[] = [];
  let active = 0;
  return async (source: Source, id: string, signal: AbortSignal) => {
    if (active >= 4) await new Promise<void>((resolve) => pending.push(resolve));
    else active++;
    try {
      signal.throwIfAborted();
      return await collections(source, id, signal);
    } finally {
      const next = pending.shift();
      if (next) next();
      else active--;
    }
  };
}

function Branch({
  source,
  container,
  load,
  select,
  initial,
  search,
  current,
}: TreeProps & { container: Container; load: typeof collections }) {
  const [open, setOpen] = useState(initial === container.id);
  const [auto, setAuto] = useState(open && !current);
  const items = useResource(
    async ({ signal }) => {
      if (!open && !search) return [];
      return load(source, container.id, signal);
    },
    [open, !!search],
  );
  useEffect(() => {
    if (auto && !current && items.data?.length) {
      setAuto(false);
      select({ source, collection: items.data[0] });
    }
  }, [auto, current, items.data, select, source]);
  const visible = items.data?.filter(
    (c) =>
      !search ||
      container.name.toLowerCase().includes(search) ||
      label(c).toLowerCase().includes(search),
  );
  if (
    search &&
    !items.refreshing &&
    !items.error &&
    !visible?.length &&
    !container.name.toLowerCase().includes(search)
  )
    return null;
  return (
    <div className="pl-3">
      <button className={node} aria-expanded={open || !!search} onClick={() => setOpen(!open)}>
        <Disclosure open={open || !!search} />
        {container.name}
      </button>
      {(open || search) && (
        <div className="ml-3 border-l border-line pl-1">
          {items.refreshing && <span>Loading…</span>}
          {items.error && <BrowserError error={items.error} />}
          {visible?.map((c) => (
            <button
              key={c.id}
              aria-current={
                current?.source.service === source.service &&
                current.collection.container_id === container.id &&
                current.collection.id === c.id
              }
              className={node}
              onClick={() => select({ source, collection: c })}
            >
              {label(c)}
            </button>
          ))}
          {!items.refreshing && !items.error && !items.data?.length && <span>No collections</span>}
        </div>
      )}
    </div>
  );
}

function ServiceTree(props: TreeProps) {
  const { source, initial, search } = props;
  const [load] = useState(collectionQueue);
  const [open, setOpen] = useState(!!initial || source.service === 'RDB');
  const expanded = open || !!search;
  const list = useResource(
    ({ signal }) => (expanded ? containers(source, signal) : Promise.resolve([])),
    [expanded],
  );
  return (
    <div>
      {source.service !== 'RDB' && (
        <button
          className={node + ' font-medium'}
          aria-expanded={expanded}
          onClick={() => setOpen(!open)}
        >
          <Disclosure open={expanded} />
          {source.service}
        </button>
      )}
      {expanded && (
        <>
          {list.refreshing && <span>Loading…</span>}
          {list.error && <BrowserError error={list.error} />}
          {list.data
            ?.filter((c) => !props.picker || !search || c.name.toLowerCase().includes(search))
            .map((c) =>
              source.service === 'RDB' && c.kind === 'cluster' ? (
                <p className="pl-4 text-muted" key={c.id}>
                  {c.name}
                </p>
              ) : props.picker ? (
                <label key={c.id} className={node}>
                  <input type="checkbox" {...props.picker(source.service, c.id)} />
                  {c.name}
                </label>
              ) : (
                <Branch load={load} key={c.id} {...props} container={c} />
              ),
            )}
          {!list.refreshing && !list.error && !list.data?.length && (
            <p className="pl-4 text-muted">No accessible resources</p>
          )}
        </>
      )}
    </div>
  );
}

export default function DataBrowser({ locale, csrf, bucket, table }: Props) {
  const [selection, select] = useState<Selection>();
  const initialStack =
    new URLSearchParams(window.location.hash.split('?')[1]).get('stack') ?? undefined;
  const [workspace, setWorkspace] = useState(!!initialStack);
  const grid = selection && (
    <Grid
      key={JSON.stringify([selection.source.service, selection.collection])}
      selection={selection}
    />
  );
  return (
    <>
      <div className="mb-3 flex gap-2">
        <Button
          aria-pressed={!workspace}
          variant={workspace ? 'ghost' : 'secondary'}
          onClick={() => setWorkspace(false)}
        >
          Data browser
        </Button>
        <Button
          aria-pressed={workspace}
          variant={workspace ? 'secondary' : 'ghost'}
          onClick={() => setWorkspace(true)}
        >
          Branch stacks
        </Button>
      </div>
      {workspace ? (
        <StackWorkspace
          initialStack={initialStack}
          csrf={csrf}
          locale={locale}
          resources={(picker) => (
            <Sources csrf={csrf} bucket={null} table={null} select={() => {}} picker={picker} />
          )}
        />
      ) : (
        <section className="grid items-start gap-4 text-sm lg:grid-cols-[17rem_minmax(0,1fr)]">
          <Sources
            csrf={csrf}
            bucket={bucket}
            table={table}
            selection={selection}
            select={select}
          />
          {selection?.source.service === 'S3' ? (
            <BucketTools
              key={selection.collection.container_id}
              csrfToken={csrf}
              locale={locale}
              selectedBucket={selection.collection.container_id}
            >
              {grid}
            </BucketTools>
          ) : (
            (grid ?? (
              <div className="rounded-xl border border-line bg-surface p-8 text-muted">
                Select a collection to browse its rows.
              </div>
            ))
          )}
        </section>
      )}
    </>
  );
}

function Sources({
  csrf,
  bucket,
  table,
  selection,
  select,
  picker,
}: Omit<Props, 'locale'> & {
  selection?: Selection;
  select: (s?: Selection) => void;
  picker?: Picker;
}) {
  const [target, setTarget] = useState<RdbTargetInput>();
  const [search, setSearch] = useState('');
  const [rdbOpen, setRdbOpen] = useState(false);
  const [connection, reconnect] = useState(0);
  return (
    <nav
      aria-label="Data sources"
      className="space-y-2 rounded-xl border border-line bg-surface p-3"
    >
      <form
        className="flex gap-1"
        onSubmit={(e) => {
          e.preventDefault();
          setSearch(String(new FormData(e.currentTarget).get('search')).trim().toLowerCase());
        }}
      >
        <Input
          name="search"
          aria-label="Resource name"
          placeholder="Resource name"
          type="search"
          onChange={(e) => {
            if (!e.target.value) setSearch('');
          }}
        />
        <Button size="sm" type="submit">
          Search
        </Button>
      </form>
      {services.map((service) => {
        if (picker && service === 'KV') return null;
        const initial = service === 'S3' ? bucket : service === 'Table' ? table : null;
        const props = {
          current: selection,
          picker,
          source: { service, csrf, target: service === 'RDB' ? target : undefined },
          initial,
          search,
          select,
        };
        if (service !== 'RDB') return <ServiceTree key={service} {...props} />;
        return (
          <div key={service}>
            <button
              className={node + ' font-medium'}
              aria-expanded={rdbOpen || !!search}
              onClick={() => setRdbOpen(!rdbOpen)}
            >
              <Disclosure open={rdbOpen || !!search} />
              RDB
            </button>
            {(rdbOpen || search) && (
              <div className="pl-3">
                <form
                  className="space-y-1"
                  onSubmit={(e) => {
                    e.preventDefault();
                    const data = new FormData(e.currentTarget);
                    setTarget({
                      resource_arn: String(data.get('resource')),
                      secret_arn: String(data.get('secret')),
                      database: String(data.get('database')) || undefined,
                    });
                    reconnect(connection + 1);
                    select(undefined);
                  }}
                >
                  <Input
                    name="resource"
                    aria-label="Resource ARN"
                    placeholder="Resource ARN"
                    defaultValue={target?.resource_arn}
                    required
                  />
                  <Input
                    name="secret"
                    aria-label="Secret ARN"
                    placeholder="Secret ARN"
                    defaultValue={target?.secret_arn}
                    required
                  />
                  <Input
                    name="database"
                    aria-label="Database"
                    placeholder="postgres"
                    defaultValue={target?.database}
                  />
                  <Button type="submit" size="sm">
                    Connect
                  </Button>
                </form>
                {target && <ServiceTree key={connection} {...props} />}
              </div>
            )}
          </div>
        );
      })}
    </nav>
  );
}
