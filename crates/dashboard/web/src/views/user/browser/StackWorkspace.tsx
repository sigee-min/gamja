import { useEffect, useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  type SelectProps,
} from '@/components/ui/select';
import { CursorPaginationBar } from '@/components/shared/PaginationBar';
import { useCursorPage } from '@/hooks/useCursorPage';
import { useResource } from '@/hooks/useResource';
import { ApiError, toError } from '@/lib/api/client';
import type { Locale } from '@/lib/types';
import { BrowserError } from './BrowserError';
import { Grid } from './Grid';
import { collections, type Service } from './source';
import {
  membersOf,
  stacks,
  type Image,
  type Key,
  type Member,
  type Point,
  type Stack,
  type Strategy,
} from './stacks';

export type Picker = (service: Service, resource: string) => { checked: boolean; onChange: () => void };
type Props = { initialStack?: string; locale: Locale; csrf: string; resources: (picker: Picker) => ReactNode };
type Action = 'Merge' | 'Promote' | 'Rollback';

const panel = 'space-y-3 rounded-xl border border-line bg-surface p-4';
const controls = 'flex flex-wrap items-center gap-2';
const date = (ms: number) => new Date(ms).toLocaleString();
const memberList = (members: readonly { service: string; resource: string }[]) =>
  members.map((m) => `${m.service} / ${m.resource}`).join(', ');
const keyLabel = (k: Key) =>
  k.service === 's3'
    ? [k.key, k.version_id].filter(Boolean).join(' · ')
    : k.service === 'table'
      ? JSON.stringify(k.pk)
      : [k.database, k.schema, k.table, JSON.stringify(k.pk)].join(' ');
const imageText = (value?: Image) =>
  !value || typeof value === 'string'
    ? value ?? 'Unavailable'
    : 'S3Bytes' in value
      ? `${value.S3Bytes} bytes`
      : JSON.stringify('Table' in value ? value.Table : value.Rdb, null, 2);

const PickerSelect = ({ label, children, ...props }: SelectProps & { label: string }) => (
  <Select {...props}>
    <SelectTrigger aria-label={label} className="w-auto"><SelectValue /></SelectTrigger>
    <SelectContent>{children}</SelectContent>
  </Select>
);

function Failure({ error, retry }: { error: Error; retry: () => void }) {
  const title =
    error instanceof ApiError && (error.status === 401 || error.status === 403)
      ? 'Access denied'
      : error instanceof ApiError && error.status === 409
        ? 'Stale result or conflict. Refresh before retrying.'
        : 'Unavailable. Refresh before retrying.';
  return (
    <div className="space-y-2">
      <BrowserError error={error} title={title} />
      <Button onClick={retry}>Refresh</Button>
    </div>
  );
}

function Modal({ busy, close, title, description, children }: {
  busy: boolean;
  close: () => void;
  title: ReactNode;
  description: ReactNode;
  children: ReactNode;
}) {
  return (
    <Dialog open onOpenChange={(v) => { if (!v && !busy) close(); }}>
      <DialogContent className="max-h-[90vh] overflow-auto">
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription>{description}</DialogDescription>
        {children}
      </DialogContent>
    </Dialog>
  );
}

function useStack(csrf: string, name: string, pending = false) {
  const status = useResource(
    ({ signal }) => (name ? stacks(csrf).get(name, signal) : Promise.resolve(null)),
    [],
    { key: name },
  );
  const state = status.data?.state;
  useEffect(() => {
    if (status.refreshing || (!pending && (status.error || !state || state === 'Ready' || state === 'Failed'))) return;
    const timer = setTimeout(() => void status.reload(), 1500);
    return () => clearTimeout(timer);
  }, [pending, state, status.error, status.refreshing, status.reload]);
  return status;
}

function Progress({ csrf, name }: { csrf: string; name: string }) {
  const s = useStack(csrf, name, true);
  return (
    <p role="status">
      {s.error ? 'Progress unavailable' : s.data ? `${s.data.state} · Step ${s.data.step}` : 'Loading progress…'}
    </p>
  );
}

function Points({ csrf, locale, members, point, choose }: {
  csrf: string;
  locale: Locale;
  members: Member[];
  point?: Point;
  choose: (p?: Point) => void;
}) {
  const points = useCursorPage(
    JSON.stringify(members),
    (cursor, signal) => stacks(csrf).points(members, cursor, signal),
    [],
  );
  if (points.error) return <Failure error={points.error} retry={points.reload} />;
  if (!points.data) return <p>Loading restore points…</p>;
  return (
    <>
      <PickerSelect
        label="Restore point"
        value={point?.stack_id ?? 'none'}
        onValueChange={(value) => choose(points.data?.items.find((p) => p.stack_id === value))}
      >
        <SelectItem value="none">Select restore point</SelectItem>
        {points.data.items.map((p) => (
          <SelectItem key={p.stack_id} value={p.stack_id}>{p.name} · {date(p.as_of_ms)}</SelectItem>
        ))}
      </PickerSelect>
      {!points.data.items.length && <p>No matching restore points on this page.</p>}
      <div onClick={() => choose(undefined)}>
        <CursorPaginationBar navigation={points.navigation} ariaLabel="Restore point pages" locale={locale} />
      </div>
    </>
  );
}

export function StackWorkspace(props: Props) {
  const { csrf, locale } = props;
  const [name, open] = useState(props.initialStack ?? '');
  const [creating, create] = useState(false);
  const [notice, setNotice] = useState<{ message: string; safety: string }>({ message: '', safety: '' });
  const list = useCursorPage('stacks', stacks(csrf).list, []);
  const detail = useStack(csrf, name);
  const stack = detail.data;
  const changed = (message: string, safety = '', pending = false) => {
    setNotice({ message, safety });
    if (pending) void detail.reload();
    else open('');
    void list.restart();
  };

  return (
    <section className="space-y-4 text-sm">
      {notice.message && (
        <div role="status" className={panel}>
          {notice.message}{' '}
          {notice.safety && (
            <a className="underline" href={`#/browser?stack=${encodeURIComponent(notice.safety)}`} target="_blank" rel="noreferrer">
              Open safety stack {notice.safety}
            </a>
          )}
        </div>
      )}
      {name ? (
        <div className={panel}>
          <div className={controls}>
            <Button variant="ghost" onClick={() => { open(''); void list.reload(); }}>All stacks</Button>
            <h2 className="font-semibold">{name}</h2>
            <Button size="sm" onClick={() => void detail.reload()} loading={detail.refreshing}>Refresh stack</Button>
          </div>
          {detail.error ? (
            <Failure error={detail.error} retry={detail.reload} />
          ) : stack && (
            <>
              <p>{stack.state} · Step {stack.step} · {date(stack.as_of_ms)} · {stack.owner_principal}</p>
              {stack.error && <p role="alert">{stack.error}</p>}
              {stack.state === 'Ready' && !detail.refreshing && (
                <StackDetail key={stack.stack_id} stack={stack} csrf={csrf} locale={locale} changed={changed} refreshStack={detail.reload} />
              )}
            </>
          )}
        </div>
      ) : (
        <div className={panel}>
          <div className={controls}>
            <h2 className="mr-auto font-semibold">Branch stacks</h2>
            <Button onClick={() => void list.reload()} loading={list.refreshing}>Refresh list</Button>
            <Button onClick={() => create(true)}>Create stack</Button>
          </div>
          {list.error ? (
            <Failure error={list.error} retry={list.reload} />
          ) : list.data && (
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-canvas">
                  <tr>{['Name', 'As of', 'Members', 'State', 'Creator'].map((h) => <th key={h} className="p-2">{h}</th>)}</tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {list.data.items.map((s) => (
                    <tr key={s.stack_id}>
                      <td className="p-2"><button className="underline" onClick={() => open(s.name)}>{s.name}</button></td>
                      <td className="p-2">{date(s.as_of_ms)}</td>
                      <td className="p-2">{memberList(s.members)}</td>
                      <td className="p-2">{s.state} · Step {s.step}</td>
                      <td className="p-2">{s.owner_principal}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!list.data.items.length && <p className="p-3">No stacks on this page.</p>}
              <CursorPaginationBar navigation={list.navigation} locale={locale} ariaLabel="Stack pages" />
            </div>
          )}
          {creating && (
            <Create
              {...props}
              close={() => create(false)}
              done={(s) => { create(false); setNotice({ message: '', safety: '' }); open(s.name); void list.restart(); }}
            />
          )}
        </div>
      )}
    </section>
  );
}

function Create({ resources, csrf, locale, done, close }: Props & { done: (s: Stack) => void; close: () => void }) {
  const [members, setMembers] = useState<Member[]>([]);
  const [name, setName] = useState('');
  const [mode, setMode] = useState('Now');
  const [time, setTime] = useState('');
  const [point, choose] = useState<Point>();
  const [busy, setBusy] = useState(false);
  const [error, fail] = useState<Error>();
  const [revision, refresh] = useState(0);
  const picker: Picker = (service, resource) => {
    const member = { service: service.toLowerCase() as Member['service'], resource };
    const match = members.find((m) => m.service === member.service && m.resource === resource);
    return {
      checked: !!match,
      onChange: () => {
        choose(undefined);
        setMembers(match ? members.filter((m) => m !== match) : [...members, member]);
      },
    };
  };
  async function submit() {
    setBusy(true);
    try {
      done(await stacks(csrf).create(name.trim(), members, mode === 'Time' ? time : '', point));
    } catch (e) {
      fail(toError(e));
      setBusy(false);
    }
  }
  const disabled = busy || !name.trim() || !members.length ||
    (mode === 'Time' && !Number.isFinite(Date.parse(time))) ||
    (mode === 'Restore point' && !point);
  return (
    <Modal busy={busy} close={close} title="Create stack" description="Select resources for a shared point in time.">
      {busy && <Progress name={name.trim()} csrf={csrf} />}
      <fieldset className="grid gap-3" disabled={busy}>
        <Input aria-label="Stack name" placeholder="Stack name" value={name} onChange={(e) => setName(e.target.value)} />
        <div key={revision}>{resources(picker)}</div>
        <p>{memberList(members)}</p>
        <PickerSelect label="Create from" value={mode} onValueChange={(v) => { setMode(v); choose(undefined); }}>
          {['Now', 'Time', 'Restore point'].map((m) => <SelectItem key={m} value={m}>{m}</SelectItem>)}
        </PickerSelect>
        {mode === 'Time' && <Input aria-label="Local time" type="datetime-local" value={time} onChange={(e) => setTime(e.target.value)} />}
        {mode === 'Restore point' && members.length > 0 && <Points key={JSON.stringify(members)} {...{ members, csrf, locale, point, choose }} />}
        {error ? (
          <Failure error={error} retry={() => { fail(undefined); choose(undefined); setMembers([]); refresh(revision + 1); }} />
        ) : (
          <Button disabled={disabled} onClick={submit}>Create</Button>
        )}
      </fieldset>
    </Modal>
  );
}

type DetailProps = {
  csrf: string;
  locale: Locale;
  refreshStack: () => void;
  stack: Stack;
  changed: (message: string, safety?: string, pending?: boolean) => void;
};

function StackDetail(props: DetailProps) {
  const { stack, csrf } = props;
  const [member, setMember] = useState(0);
  const [browse, setBrowse] = useState(false);
  const [action, setAction] = useState<Action>();
  const m = stack.members[member];
  const branchSource = { service: 'Table' as const, csrf, branchName: m.branch_id };
  const branchTables = useResource(
    ({ signal }) => (browse ? collections(branchSource, m.resource, signal) : Promise.resolve(null)),
    [],
    { key: browse ? m.branch_id : '' },
  );
  return (
    <>
      <div className={controls}>
        <PickerSelect label="Member" value={String(member)} onValueChange={(v) => { setMember(Number(v)); setBrowse(false); }}>
          {stack.members.map((item, i) => <SelectItem key={item.branch_id} value={String(i)}>{item.service} / {item.resource}</SelectItem>)}
        </PickerSelect>
        {m.service === 'table' && <Button onClick={() => setBrowse(!browse)}>{browse ? 'View diff' : 'Browse branch'}</Button>}
        {(['Merge', 'Promote', 'Rollback'] as const).map((a) => (
          <Button key={a} variant="secondary" onClick={() => setAction(a)}>{a}</Button>
        ))}
      </div>
      {browse ? (
        branchTables.error ? (
          <Failure error={branchTables.error} retry={branchTables.reload} />
        ) : branchTables.data?.[0] ? (
          <Grid selection={{ source: branchSource, collection: branchTables.data[0] }} />
        ) : (
          <p>{branchTables.refreshing ? 'Loading…' : 'Table unavailable'}</p>
        )
      ) : (
        <Diff key={`${stack.stack_id}:${member}`} {...props} member={member} />
      )}
      {action && <Confirm {...props} action={action} close={() => setAction(undefined)} />}
    </>
  );
}

function Diff({ stack, csrf, locale, member }: DetailProps & { member: number }) {
  const [filter, setFilter] = useState('all');
  const diff = useCursorPage(
    `${stack.stack_id}:${member}`,
    (cursor, signal) => stacks(csrf).diff(stack, member, cursor, signal),
    [],
  );
  const matches = (e: { change: string }) => filter === 'all' || e.change === filter;
  return (
    <>
      <div className={controls}>
        <PickerSelect label="Filter this diff page" value={filter} onValueChange={setFilter}>
          <SelectItem value="all">All changes</SelectItem>
          {['Added', 'Modified', 'Deleted'].map((k) => <SelectItem key={k} value={k.toLowerCase()}>{k}</SelectItem>)}
        </PickerSelect>
        <Button onClick={() => void diff.restart()} loading={diff.refreshing}>Refresh diff</Button>
      </div>
      {diff.error ? (
        <Failure error={diff.error} retry={diff.restart} />
      ) : diff.data && (
        <>
          <div className="overflow-x-auto">
            <table aria-label="Member changes" className="w-full text-left text-xs">
              <thead className="bg-canvas">
                <tr>{['Change', 'Key', 'Base', 'Main', 'Branch'].map((h) => <th className="p-2" key={h}>{h}</th>)}</tr>
              </thead>
              <tbody className="divide-y divide-line">
                {diff.data.page.entries.map((e, i) => matches(e) ? (
                  <tr key={i} className="align-top">
                    <td className="p-2">{e.change}</td>
                    <td className="p-2 break-all">{keyLabel(e.key)}</td>
                    {(['base', 'main', 'branch'] as const).map((side) => (
                      <td key={side} className="min-w-32 p-2">
                        <pre className="whitespace-pre-wrap break-all">{imageText(diff.data?.details?.[i]?.[side])}</pre>
                        {e.key.service === 's3' && <p>ETag {e[`${side}_etag`] ?? 'Unavailable'}</p>}
                      </td>
                    ))}
                  </tr>
                ) : null)}
              </tbody>
            </table>
          </div>
          {!diff.data.page.entries.some(matches) && <p>No matching changes on this page.</p>}
          <CursorPaginationBar navigation={diff.navigation} ariaLabel="Diff pages" locale={locale} />
        </>
      )}
    </>
  );
}

function Confirm({ action, stack, csrf, locale, changed, refreshStack, close }: DetailProps & { action: Action; close: () => void }) {
  const [strategy, setStrategy] = useState<Strategy>('fail_on_conflict');
  const [id] = useState(() => crypto.randomUUID());
  const [point, choose] = useState<Point>();
  const [busy, setBusy] = useState(false);
  const [error, fail] = useState<Error>();
  const rollback = action === 'Rollback';
  const merge = action === 'Merge' ? { merge_id: id, strategy } : undefined;
  const api = stacks(csrf);
  const preview = useResource(
    ({ signal }) => (rollback ? Promise.resolve(null) : api.preview(stack, merge, signal)),
    [],
    { key: strategy },
  );
  const p = preview.data;
  const current = p && p.stack_id === stack.stack_id && p.strategy === strategy;
  const allowed = rollback
    ? !!point
    : current && p.eligible && (strategy !== 'fail_on_conflict' || p.conflict_count === 0);
  const problem = error ?? preview.error;
  async function apply() {
    if (!allowed || busy || preview.refreshing || problem) return;
    setBusy(true);
    try {
      if (rollback && point) {
        const result = await api.rollback(stack, point);
        changed(`Main rolled back to ${point.name}.`, result.safety_stack);
      } else {
        const result = await api.apply(stack, merge);
        if (result && result.state !== 'Ready') changed(`Merge submitted for ${stack.name}.`, '', true);
        else changed(`${stack.name}${merge ? ' merged into main.' : ' promoted to main.'}`);
      }
    } catch (e) {
      fail(toError(e));
      setBusy(false);
    }
  }
  return (
    <Modal busy={busy} close={close} title={`${action} ${stack.name}`} description={rollback ? 'Restore main for these members.' : 'Apply all members to main.'}>
      {busy && !rollback && <Progress name={stack.name} csrf={csrf} />}
      <p>{stack.members.map((m) => m.resource).join(', ')}</p>
      {action === 'Merge' && (
        <PickerSelect label="Strategy" disabled={busy} value={strategy} onValueChange={(v) => { fail(undefined); setStrategy(v as Strategy); }}>
          {['fail_on_conflict', 'prefer_main', 'prefer_branch'].map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}
        </PickerSelect>
      )}
      {problem ? (
        <Failure error={problem} retry={() => { fail(undefined); choose(undefined); void preview.reload(); }} />
      ) : rollback ? (
        <Points members={membersOf(stack)} {...{ csrf, locale, point, choose }} />
      ) : preview.refreshing ? (
        <p>Checking conflicts…</p>
      ) : !current ? (
        <Failure error={new Error('Preview unavailable or stale. Refresh the stack.')} retry={refreshStack} />
      ) : (
        <>
          <p>{p.conflict_count} conflicts · {p.strategy}</p>
          {p.conflicts.map((c, i) => (
            <div key={i}>
              <strong>{c.service} / {c.resource} ({c.count})</strong>
              {c.keys.map((k, j) => <pre key={j} className="whitespace-pre-wrap break-all">{keyLabel(k)}</pre>)}
              {c.truncated && <p>Additional keys omitted</p>}
            </div>
          ))}
          {!allowed && <p role="alert">Blocked by preview</p>}
        </>
      )}
      <Button disabled={!allowed || busy || !!problem || preview.refreshing} onClick={apply}>
        Confirm {action.toLowerCase()}{point ? ` to ${point.name}` : ''}
      </Button>
    </Modal>
  );
}
