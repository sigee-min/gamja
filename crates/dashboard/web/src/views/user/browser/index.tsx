import { useCallback, useEffect, useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { FormField } from '@/components/shared/FormField';
import { Input } from '@/components/ui/input';
import { ErrorState } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import type { RdbTargetInput } from '@/lib/types/rdb';
import { cn } from '@/lib/utils';
import { BucketTools } from './BucketTools';
import { Grid } from './Grid';
import { StackWorkspace, type Picker } from './StackWorkspace';
import { collectionName, collections, containers, services, type Collection, type Container, type Selection, type Source } from './source';

type Props = { locale: Locale; csrf: string; bucket: string | null; table: string | null; stacks: boolean };
type TreeProps = {
  picker?: Picker;
  current?: Selection;
  source: Source;
  search: string;
  initial: string | null;
  select: (s: Selection) => void;
};

const node =
  'flex min-h-8 w-full items-center gap-2 rounded-md px-2 py-1 text-left wrap-anywhere hover:bg-sunk aria-[current=true]:bg-accent-soft aria-[current=true]:font-semibold phone:min-h-11';
const note = 'px-2 py-1 text-ink3';
const Loading = () => <p role="status" className={note}>{t('state.loading')}</p>;
const label = (c: Collection) => (c.namespace ? `${c.namespace}.${c.name}` : collectionName(c));
const Disclosure = ({ open }: { open: boolean }) => {
  const Icon = open ? ChevronDown : ChevronRight;
  return <Icon aria-hidden className="h-4 w-4 text-ink3" />;
};

// Keep list calls bounded when search expands many containers.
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

function Branch({ source, container, load, select, initial, search, current }: TreeProps & { container: Container; load: typeof collections }) {
  const [open, setOpen] = useState(initial === container.id);
  const [auto, setAuto] = useState(open && !current);
  const items = useResource(async ({ signal }) => (open || search ? load(source, container.id, signal) : []), [open, !!search]);
  useEffect(() => {
    if (auto && !current && items.data?.length) {
      setAuto(false);
      select({ source, collection: items.data[0] });
    }
  }, [auto, current, items.data, select, source]);
  const visible = items.data?.filter((c) => !search || container.name.toLowerCase().includes(search) || label(c).toLowerCase().includes(search));
  if (search && !items.refreshing && !items.error && !visible?.length && !container.name.toLowerCase().includes(search)) return null;
  const expanded = open || !!search;
  return (
    <div className="pl-3">
      <button className={node} aria-expanded={expanded} onClick={() => setOpen(!open)}>
        <Disclosure open={expanded} />{container.name}
      </button>
      {expanded && (
        <div className="ml-3 border-l border-line pl-1">
          {items.refreshing && <Loading />}
          {items.error && <ErrorState error={items.error} subject={container.name} onRetry={items.reload} retrying={items.refreshing} />}
          {visible?.map((c) => (
            <button
              key={c.id}
              aria-current={current?.source.service === source.service && current.collection.container_id === container.id && current.collection.id === c.id}
              className={node}
              onClick={() => select({ source, collection: c })}
            >
              {label(c)}
            </button>
          ))}
          {!items.refreshing && !items.error && !items.data?.length && <p className={note}>{t('userView.no_collections')}</p>}
        </div>
      )}
    </div>
  );
}

function ServiceTree(props: TreeProps) {
  const { source, initial, search, picker } = props;
  const [load] = useState(collectionQueue);
  const [open, setOpen] = useState(!!initial || source.service === 'RDB');
  const expanded = open || !!search;
  const list = useResource(({ signal }) => (expanded ? containers(source, signal) : Promise.resolve([])), [expanded]);
  return (
    <div>
      {source.service !== 'RDB' && (
        <button className={`${node} font-medium`} aria-expanded={expanded} onClick={() => setOpen(!open)}>
          <Disclosure open={expanded} />{source.service}
        </button>
      )}
      {expanded && (
        <>
          {list.refreshing && <Loading />}
          {list.error && <ErrorState error={list.error} subject={source.service} onRetry={list.reload} retrying={list.refreshing} />}
          {list.data
            ?.filter((c) => !picker || !search || c.name.toLowerCase().includes(search))
            .map((c) =>
              source.service === 'RDB' && c.kind === 'cluster' ? (
                <p className={note} key={c.id}>{c.name}</p>
              ) : picker ? (
                <label key={c.id} className={node}><input type="checkbox" {...picker(source.service, c.id)} />{c.name}</label>
              ) : (
                <Branch load={load} key={c.id} {...props} container={c} />
              ),
            )}
          {!list.refreshing && !list.error && !list.data?.length && <p className={note}>{t('userView.no_resources')}</p>}
        </>
      )}
    </div>
  );
}

function Sources({ csrf, bucket, table, selection, select, picker, className }: Omit<Props, 'locale' | 'stacks'> & {
  className?: string;
  selection?: Selection;
  select: (s?: Selection) => void;
  picker?: Picker;
}) {
  const [target, setTarget] = useState<RdbTargetInput>();
  const [search, setSearch] = useState('');
  const [rdbOpen, setRdbOpen] = useState(false);
  const [connection, reconnect] = useState(0);
  return (
    <nav aria-label={t('userView.sources')} className={cn('rounded-lg border border-line bg-card p-2', className)}>
      <form className="mb-2 flex gap-2" onSubmit={(e) => { e.preventDefault(); setSearch(String(new FormData(e.currentTarget).get('search')).trim().toLowerCase()); }}>
        <Input name="search" aria-label={t('userView.resource_name')} placeholder={t('userView.resource_name')} type="search" onChange={(e) => { if (!e.target.value) setSearch(''); }} />
        <Button type="submit">{t('userView.search')}</Button>
      </form>
      {services.map((service) => {
        if (picker && service === 'KV') return null;
        const props = {
          current: selection,
          picker,
          source: { service, csrf, target: service === 'RDB' ? target : undefined },
          initial: service === 'S3' ? bucket : service === 'Table' ? table : null,
          search,
          select,
        };
        if (service !== 'RDB') return <ServiceTree key={service} {...props} />;
        return (
          <div key={service}>
            <button className={`${node} font-medium`} aria-expanded={rdbOpen || !!search} onClick={() => setRdbOpen(!rdbOpen)}>
              <Disclosure open={rdbOpen || !!search} />RDB
            </button>
            {(rdbOpen || search) && (
              <div className="pl-3">
                <form
                  className="my-2 space-y-3"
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
                  <p className="text-ink3">{t('userView.rdb_hint')}</p>
                  <FormField label={t('userView.resource_arn')}>
                    {(field) => <Input {...field} name="resource" defaultValue={target?.resource_arn} required />}
                  </FormField>
                  <FormField label={t('userView.secret_arn')}>
                    {(field) => <Input {...field} name="secret" defaultValue={target?.secret_arn} required />}
                  </FormField>
                  <FormField label={t('userView.database_optional')}>
                    {(field) => <Input {...field} name="database" placeholder="postgres" defaultValue={target?.database} />}
                  </FormField>
                  <Button type="submit">{t('userView.connect')}</Button>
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

/** The Data browser page, or the Branches page (`stacks`), which picks from the same sources. */
export default function DataBrowser({ locale, csrf, bucket, table, stacks }: Props) {
  const [selection, setSelection] = useState<Selection>();
  // Below 1024 px the sources and the rows take turns.
  const [choosing, setChoosing] = useState(false);
  const select = useCallback((next?: Selection) => {
    setSelection(next);
    setChoosing(false);
  }, []);
  const grid = selection && <Grid key={JSON.stringify([selection.source.service, selection.collection])} selection={selection} />;
  if (stacks) {
    return (
      <StackWorkspace
        initialStack={new URLSearchParams(window.location.hash.split('?')[1]).get('stack') ?? undefined}
        csrf={csrf}
        locale={locale}
        resources={(picker) => <Sources csrf={csrf} bucket={null} table={null} select={() => {}} picker={picker} />}
      />
    );
  }
  return (
    <section className="grid grid-cols-1 items-start gap-4 text-sm lg:grid-cols-[17rem_minmax(0,1fr)]">
      {selection && !choosing && (
        <Button className="justify-self-start lg:hidden" onClick={() => setChoosing(true)}>{t('userView.other_data')}</Button>
      )}
      <Sources
        className={selection && !choosing ? 'max-lg:hidden' : undefined}
        csrf={csrf}
        bucket={bucket}
        table={table}
        selection={selection}
        select={select}
      />
      {selection?.source.service === 'S3' ? (
        <BucketTools key={selection.collection.container_id} csrfToken={csrf} locale={locale} selectedBucket={selection.collection.container_id}>
          {grid}
        </BucketTools>
      ) : (
        grid ?? (
          <div className="max-w-prose space-y-1 px-1 py-2">
            <h2 className="text-base font-semibold">{t('userView.start_title')}</h2>
            <p className="text-ink2">{t('userView.start_body')}</p>
          </div>
        )
      )}
    </section>
  );
}
