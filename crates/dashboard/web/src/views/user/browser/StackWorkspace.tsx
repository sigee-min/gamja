import { useEffect, useRef, useState, type ReactNode } from 'react';
import { ArrowLeft, Plus } from 'lucide-react';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { FormField } from '@/components/shared/FormField';
import { Name } from '@/components/shared/Name';
import { useNotifications } from '@/components/shared/notifications';
import { EmptyState, ErrorState, SkeletonLines } from '@/components/shared/state';
import { LocalTimeField } from '@/components/user/LocalTimeField';
import { TimeCell } from '@/components/user/TimeCell';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  type SelectProps,
} from '@/components/ui/select';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { CursorPaginationBar, cursorEmptyMessage } from '@/components/shared/PaginationBar';
import { useCursorPage } from '@/hooks/useCursorPage';
import { useResource } from '@/hooks/useResource';
import { byteText, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { Grid } from './Grid';
import { collections, services, type Service } from './source';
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

const controls = 'flex flex-wrap items-center gap-2';
const STRATEGIES = ['fail_on_conflict', 'prefer_main', 'prefer_branch'] as const;
const CHANGES = { added: '+', modified: '~', deleted: '-' } as const;

const serviceName = (service: string) =>
  services.find((name) => name.toLowerCase() === service) ?? service;
const memberName = ({ service, resource }: { service: string; resource: string }) =>
  `${serviceName(service)} / ${resource}`;
const memberNames = (members: readonly { service: string; resource: string }[]) =>
  members.map(memberName).join(', ');
const keyLabel = (k: Key) =>
  k.service === 's3'
    ? [k.key, k.version_id].filter(Boolean).join(' · ')
    : k.service === 'table'
      ? JSON.stringify(k.pk)
      : [k.database, k.schema, k.table, JSON.stringify(k.pk)].join(' ');

/** Only a finished or a failed branch ends its work; every other state still moves. */
const settled = (state: Stack['state']) => state === 'Ready' || state === 'Failed';

function BranchState({ state, step }: Pick<Stack, 'state' | 'step'>) {
  const word = t(`userView.branch_${state}`);
  return (
    <StatusLabel
      state={settled(state) ? state.toLowerCase() : 'running'}
      label={settled(state) ? word : t('userView.branch_step', { state: word, step })}
    />
  );
}

/** One side of a change: a size, the item, or why there is nothing to show. */
function ImageValue({ value, etag }: { value?: Image; etag?: string }) {
  if (!value || typeof value === 'string') {
    return <span className="text-ink3">{t(`userView.image_${value ?? 'Unavailable'}`)}</span>;
  }
  if ('S3Bytes' in value) {
    return (
      <>
        <span className="tabular-nums">{byteText(value.S3Bytes)}</span>
        {etag && <span className="font-code block text-xs text-ink3">ETag {etag}</span>}
      </>
    );
  }
  return (
    <pre className="font-code wrap-anywhere whitespace-pre-wrap">
      {JSON.stringify('Table' in value ? value.Table : value.Rdb, null, 2)}
    </pre>
  );
}

const PickerSelect = ({ label, children, ...props }: SelectProps & { label: string }) => (
  <Select {...props}>
    <SelectTrigger aria-label={label} className="w-auto max-w-full"><SelectValue /></SelectTrigger>
    <SelectContent>{children}</SelectContent>
  </Select>
);

/** Focus starts on Cancel when the action changes main. */
function Modal({ busy, close, title, description, children, action, cancelFirst }: {
  busy: boolean;
  close: () => void;
  title: string;
  description: string;
  children: ReactNode;
  action: ReactNode;
  cancelFirst?: boolean;
}) {
  const cancel = useRef<HTMLButtonElement>(null);
  return (
    <Dialog open onOpenChange={(v) => { if (!v && !busy) close(); }}>
      <DialogContent
        className="text-sm"
        onOpenAutoFocus={(event) => {
          if (!cancelFirst) return;
          event.preventDefault();
          cancel.current?.focus();
        }}
      >
        <DialogHeader>
          <DialogTitle className="wrap-anywhere">{title}</DialogTitle>
          <DialogDescription className="wrap-anywhere">{description}</DialogDescription>
        </DialogHeader>
        {children}
        <DialogFooter>
          <Button ref={cancel} disabled={busy} onClick={close}>{t('op.cancel')}</Button>
          {action}
        </DialogFooter>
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
    if (status.refreshing || (!pending && (status.error || !state || settled(state)))) return;
    const timer = setTimeout(() => void status.reload(), 1500);
    return () => clearTimeout(timer);
  }, [pending, state, status.error, status.refreshing, status.reload]);
  return status;
}

function Progress({ csrf, name }: { csrf: string; name: string }) {
  const s = useStack(csrf, name, true);
  return (
    <div role="status">
      {s.error ? t('userView.progress_unknown') : s.data ? <BranchState {...s.data} /> : t('state.loading')}
    </div>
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
  if (points.error) return <ErrorState error={points.error} subject={t('userView.restore_point')} onRetry={points.reload} />;
  if (!points.data) return <SkeletonLines lines={2} />;
  return (
    <>
      <PickerSelect
        label={t('userView.restore_point')}
        value={point?.stack_id ?? 'none'}
        onValueChange={(value) => choose(points.data?.items.find((p) => p.stack_id === value))}
      >
        <SelectItem value="none">{t('userView.choose_restore_point')}</SelectItem>
        {points.data.items.map((p) => (
          <SelectItem key={p.stack_id} value={p.stack_id}>{p.name} · {utcTimestamp(p.as_of_ms)}</SelectItem>
        ))}
      </PickerSelect>
      {!points.data.items.length && <p className="text-ink2">{cursorEmptyMessage(points.navigation, t('userView.no_restore_points'), locale)}</p>}
      <div onClick={() => choose(undefined)}>
        <CursorPaginationBar navigation={points.navigation} ariaLabel={t('userView.restore_point_pages')} locale={locale} />
      </div>
    </>
  );
}

export function StackWorkspace(props: Props) {
  const { csrf, locale } = props;
  const [name, open] = useState(props.initialStack ?? '');
  const [creating, create] = useState(false);
  const { done } = useNotifications();
  const list = useCursorPage('stacks', stacks(csrf).list, []);
  const detail = useStack(csrf, name);
  const stack = detail.data;
  const changed = (pending = false) => {
    if (pending) void detail.reload();
    else open('');
    void list.restart();
  };

  return (
    <section className="space-y-4 text-sm">
      {name ? (
        <>
          <Button variant="ghost" icon={ArrowLeft} className="-ml-3" onClick={() => { open(''); void list.reload(); }}>
            {t('userView.all_branches')}
          </Button>
          {detail.error ? (
            <ErrorState error={detail.error} subject={name} onRetry={detail.reload} />
          ) : !stack ? (
            <SkeletonLines lines={4} />
          ) : (
            <StackDetail key={stack.stack_id} stack={stack} csrf={csrf} locale={locale} changed={changed} refreshStack={detail.reload} refreshing={detail.refreshing} loadedAt={detail.updatedAt} />
          )}
        </>
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="max-w-3xl text-ink2">{t('userView.branches_intro')}</p>
            <div className={controls}>
              <Button onClick={() => void list.reload()} loading={list.refreshing}>{t('nav.refresh')}</Button>
              <Button variant="primary" icon={Plus} onClick={() => create(true)}>{t('userView.create_branch')}</Button>
            </div>
          </div>
          {list.error ? (
            <ErrorState error={list.error} subject={t('nav.branches')} onRetry={list.reload} />
          ) : !list.data ? (
            <SkeletonLines lines={5} />
          ) : (
            <div className="overflow-hidden rounded-lg border border-line bg-card">
              {list.data.items.length ? (
                <Table aria-label={t('nav.branches')}>
                  <TableHeader>
                    <TableRow>
                      {['userView.name', 'common.status', 'userView.resources', 'userView.as_of', 'userView.created_by'].map((h) => <TableHead key={h}>{t(h)}</TableHead>)}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {list.data.items.map((s) => (
                      <TableRow key={s.stack_id}>
                        <TableCell className="max-w-80 font-medium">
                          <button type="button" className="text-accent underline wrap-anywhere" onClick={() => open(s.name)}>{s.name}</button>
                        </TableCell>
                        <TableCell>
                          <BranchState {...s} />
                          {s.error && <span className="block text-ink2">{s.error}</span>}
                        </TableCell>
                        <TableCell>
                          <ul>
                            {s.members.map((m) => (
                              <li key={m.branch_id}>
                                {serviceName(m.service)} / <Name>{m.resource}</Name>
                              </li>
                            ))}
                          </ul>
                        </TableCell>
                        <TimeCell ms={s.as_of_ms} />
                        <TableCell className="wrap-break-word">{s.owner_principal}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              ) : (
                <EmptyState
                  title={cursorEmptyMessage(list.navigation, t('userView.no_branches'), locale)}
                  description={!list.navigation.hasNext && !list.navigation.hasPrevious && t('userView.no_branches_hint')}
                />
              )}
              <CursorPaginationBar navigation={list.navigation} locale={locale} ariaLabel={t('userView.branch_pages')} />
            </div>
          )}
          {creating && (
            <Create
              {...props}
              close={() => create(false)}
              done={(s) => {
                create(false);
                done({ action: t('userView.create_branch'), target: s.name });
                open(s.name);
                void list.restart();
              }}
            />
          )}
        </>
      )}
    </section>
  );
}

function Create({ resources, csrf, locale, done, close }: Props & { done: (s: Stack) => void; close: () => void }) {
  const [members, setMembers] = useState<Member[]>([]);
  const [name, setName] = useState('');
  const [mode, setMode] = useState('now');
  const [time, setTime] = useState('');
  const [point, choose] = useState<Point>();
  const [busy, setBusy] = useState(false);
  const { failed } = useNotifications();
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
      done(await stacks(csrf).create(name.trim(), members, mode === 'time' ? time : '', point));
    } catch (e) {
      failed({ action: t('userView.create_branch'), target: name.trim() }, e);
      setBusy(false);
    }
  }
  const disabled = busy || !name.trim() || !members.length ||
    (mode === 'time' && !Number.isFinite(Date.parse(time))) ||
    (mode === 'point' && !point);
  return (
    <Modal
      busy={busy}
      close={close}
      title={t('userView.create_branch')}
      description={t('userView.create_desc')}
      action={<Button variant="primary" disabled={disabled} onClick={submit}>{t('userView.create_branch')}</Button>}
    >
      {busy && <Progress name={name.trim()} csrf={csrf} />}
      <fieldset className="grid min-w-0 gap-4" disabled={busy}>
        <FormField label={t('userView.branch_name')}>
          {(field) => <Input {...field} value={name} onChange={(e) => setName(e.target.value)} />}
        </FormField>
        <div className="space-y-2">
          <p className="font-medium">{t('userView.resources')}</p>
          <div className="max-h-72 overflow-y-auto">{resources(picker)}</div>
          <p className="text-ink2 wrap-anywhere" role="status">
            {members.length ? t('userView.selected', { names: memberNames(members) }) : t('userView.none_selected')}
          </p>
        </div>
        <div className="space-y-2">
          <p className="font-medium">{t('userView.create_from')}</p>
          <PickerSelect label={t('userView.create_from')} value={mode} onValueChange={(v) => { setMode(v); choose(undefined); }}>
            {['now', 'time', 'point'].map((m) => <SelectItem key={m} value={m}>{t(`userView.from_${m}`)}</SelectItem>)}
          </PickerSelect>
          {mode === 'time' && (
            <div className="pb-4 phone:pb-0">
              <LocalTimeField label={t('userView.local_time')} defaultValue={time} onChange={setTime} />
            </div>
          )}
          {mode === 'point' && (members.length > 0
            ? <Points key={JSON.stringify(members)} {...{ members, csrf, locale, point, choose }} />
            : <p className="text-ink2">{t('userView.none_selected')}</p>)}
        </div>
      </fieldset>
    </Modal>
  );
}

type DetailProps = {
  csrf: string;
  locale: Locale;
  refreshStack: () => void;
  stack: Stack;
  /** `pending`: the work has only started. */
  changed: (pending?: boolean) => void;
};

function StackDetail(props: DetailProps & { refreshing: boolean; loadedAt: number | null }) {
  const { stack, csrf, refreshing, loadedAt, refreshStack } = props;
  const ready = stack.state === 'Ready';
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
  const picker = (
    <>
      <PickerSelect label={t('userView.member')} value={String(member)} onValueChange={(v) => { setMember(Number(v)); setBrowse(false); }}>
        {stack.members.map((item, i) => <SelectItem key={item.branch_id} value={String(i)}>{memberName(item)}</SelectItem>)}
      </PickerSelect>
      {m.service === 'table' && <Button onClick={() => setBrowse(!browse)}>{t(browse ? 'userView.view_changes' : 'userView.browse_branch')}</Button>}
    </>
  );
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <h2 className="text-base font-semibold wrap-anywhere">{stack.name}</h2>
            <BranchState {...stack} />
          </div>
          <p className="text-ink2">
            {t('userView.branch_origin', { time: utcTimestamp(stack.as_of_ms), name: stack.owner_principal })}
          </p>
        </div>
        <div className={controls}>
          <Button onClick={refreshStack} loading={refreshing}>{t('nav.refresh')}</Button>
          {ready && (['Rollback', 'Promote', 'Merge'] as const).map((a) => (
            <Button key={a} variant={a === 'Merge' ? 'primary' : 'secondary'} disabled={refreshing} onClick={() => setAction(a)}>{t(`userView.ask_${a}`)}</Button>
          ))}
        </div>
      </div>
      {stack.state === 'Failed' && (
        <div role="alert" className="space-y-1 rounded-md border border-bad bg-bad-soft px-3 py-2">
          {stack.error && <p className="font-semibold text-bad wrap-anywhere">{stack.error}</p>}
          <p className="text-ink2">{t('userView.branch_failed_hint')}</p>
        </div>
      )}
      {!settled(stack.state) && <p className="text-ink2">{t('userView.branch_busy_hint')}</p>}
      {ready && (
        <div className="overflow-hidden rounded-lg border border-line bg-card">
          {browse ? (
            <div className="space-y-3 p-4">
              <div className={controls}>{picker}</div>
              {branchTables.error ? (
                <ErrorState error={branchTables.error} subject={memberName(m)} onRetry={branchTables.reload} />
              ) : branchTables.data?.[0] ? (
                <Grid selection={{ source: branchSource, collection: branchTables.data[0] }} />
              ) : branchTables.refreshing ? (
                <SkeletonLines lines={5} />
              ) : (
                <p>{t('userView.no_collections')}</p>
              )}
            </div>
          ) : (
            <Diff key={`${member}:${loadedAt}`} {...props} member={member}>{picker}</Diff>
          )}
        </div>
      )}
      {action && <Confirm {...props} action={action} close={() => setAction(undefined)} />}
    </>
  );
}

function Diff({ stack, csrf, locale, member, children }: DetailProps & { member: number; children: ReactNode }) {
  const [filter, setFilter] = useState('all');
  const diff = useCursorPage(
    `${stack.stack_id}:${member}`,
    (cursor, signal) => stacks(csrf).diff(stack, member, cursor, signal),
    [],
  );
  const matches = (e: { change: string }) => filter === 'all' || e.change === filter;
  return (
    <>
      <div className={`${controls} px-4 py-3`}>
        {children}
        <PickerSelect label={t('userView.filter_changes')} value={filter} onValueChange={setFilter}>
          <SelectItem value="all">{t('userView.change_all')}</SelectItem>
          {Object.keys(CHANGES).map((k) => <SelectItem key={k} value={k}>{t(`userView.change_${k}`)}</SelectItem>)}
        </PickerSelect>
      </div>
      {diff.error ? (
        <div className="px-4 pb-4"><ErrorState error={diff.error} subject={t('userView.member_changes')} onRetry={diff.restart} /></div>
      ) : !diff.data ? (
        <SkeletonLines lines={4} className="px-4 pb-4" />
      ) : (
        <>
          {diff.data.page.entries.some(matches) ? (
            <Table aria-label={t('userView.member_changes')}>
              <TableHeader>
                <TableRow>
                  {['key', 'change', 'side_base', 'side_main', 'side_branch'].map((h) => <TableHead key={h}>{t(`userView.${h}`)}</TableHead>)}
                </TableRow>
              </TableHeader>
              <TableBody>
                {diff.data.page.entries.map((e, i) => matches(e) && (
                  <TableRow key={i} className="align-top">
                    <TableCell className="align-top"><Name>{keyLabel(e.key)}</Name></TableCell>
                    <TableCell className="align-top whitespace-nowrap">
                      <span aria-hidden className="font-code mr-2 font-semibold text-accent">{CHANGES[e.change]}</span>
                      {t(`userView.change_${e.change}`)}
                    </TableCell>
                    {(['base', 'main', 'branch'] as const).map((side) => (
                      <TableCell key={side} className="align-top">
                        <ImageValue value={diff.data?.details?.[i]?.[side]} etag={e[`${side}_etag`]} />
                      </TableCell>
                    ))}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <p className="px-4 pb-4 text-ink2">
              {filter === 'all'
                ? cursorEmptyMessage(diff.navigation, t('userView.no_changes'), locale)
                : t('userView.no_matching_changes')}
            </p>
          )}
          <CursorPaginationBar navigation={diff.navigation} ariaLabel={t('userView.change_pages')} locale={locale} />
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
  const { notify, done, failed } = useNotifications();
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
  const operation = { action: t(`userView.ask_${action}`), target: stack.name };
  // The next try starts from the branch as it is then, with a new check.
  const end = (error: unknown, reads = false) => {
    failed(reads ? { ...operation, mode: t('notify.mode_preview'), reads } : operation, error);
    close();
    refreshStack();
  };
  useEffect(() => {
    if (preview.error) end(preview.error, true);
  }, [preview.error]);
  async function apply() {
    if (!allowed || busy || preview.refreshing) return;
    setBusy(true);
    try {
      if (rollback && point) {
        const result = await api.rollback(stack, point);
        changed();
        done(operation, {
          note: t('userView.rolled_back', { point: point.name }),
          link: {
            label: t('userView.open_safety', { name: result.safety_stack }),
            href: `#/branches?stack=${encodeURIComponent(result.safety_stack)}`,
          },
        });
      } else {
        const result = await api.apply(stack, merge);
        const pending = !!result && result.state !== 'Ready';
        changed(pending);
        if (pending) notify({ tone: 'info', title: t('userView.merge_started', { name: stack.name }) });
        else done(operation);
      }
    } catch (e) {
      end(e);
    }
  }
  const names = { name: stack.name, members: memberNames(stack.members), point: point?.name ?? '' };
  return (
    <Modal
      busy={busy}
      close={close}
      cancelFirst
      title={t(`userView.title_${action}`, names)}
      description={t(`userView.desc_${action}`, names)}
      action={
        <Button variant={rollback ? 'danger' : 'primary'} disabled={!allowed || preview.refreshing} loading={busy} onClick={apply}>
          {t(rollback && point ? 'userView.do_Rollback_to' : `userView.do_${action}`, names)}
        </Button>
      }
    >
      {busy && !rollback && <Progress name={stack.name} csrf={csrf} />}
      {action === 'Merge' && (
        <div className="space-y-2">
          <p className="font-medium">{t('userView.strategy')}</p>
          <PickerSelect label={t('userView.strategy')} disabled={busy} value={strategy} onValueChange={(v) => setStrategy(v as Strategy)}>
            {STRATEGIES.map((s) => <SelectItem key={s} value={s}>{t(`userView.${s}`)}</SelectItem>)}
          </PickerSelect>
        </div>
      )}
      {rollback ? (
        <Points members={membersOf(stack)} {...{ csrf, locale, point, choose }} />
      ) : preview.refreshing ? (
        <p role="status">{t('userView.checking')}</p>
      ) : !current ? (
        <div className="space-y-2">
          <p className="text-warn">{t('userView.preview_old')}</p>
          <Button onClick={refreshStack}>{t('userView.check_again')}</Button>
        </div>
      ) : (
        <>
          <StatusLabel
            state={allowed ? 'ready' : 'warning'}
            className="whitespace-normal"
            label={[
              t(p.conflict_count === 0 ? 'userView.conflicts_none' : p.conflict_count === 1 ? 'userView.conflicts_one' : 'userView.conflicts_many', { count: p.conflict_count }),
              strategy !== 'fail_on_conflict' && t(`userView.${strategy}`),
            ].filter(Boolean).join(' · ')}
          />
          {!allowed && <p role="alert" className="text-ink2">{t(p.conflict_count ? `userView.blocked_${action}` : 'userView.blocked')}</p>}
          {p.conflicts.map((c) => (
            <div key={memberName(c)} className="space-y-1">
              <p className="font-medium wrap-anywhere">{t('userView.conflicts_in', { name: memberName(c), count: c.count })}</p>
              <ul className="font-code max-h-48 space-y-1 overflow-y-auto rounded-md bg-sunk px-3 py-2 wrap-anywhere">
                {c.keys.map((k, j) => <li key={j}>{keyLabel(k)}</li>)}
              </ul>
              {c.truncated && <p className="text-ink2">{t('userView.more_keys')}</p>}
            </div>
          ))}
        </>
      )}
    </Modal>
  );
}
