import * as React from 'react';
import { IssuedJoinTokenDialog } from '@/components/modals/IssuedJoinTokenDialog';
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog';
import { type Notice, type Operation, useNotifications } from '@/components/shared/notifications';
import { doneNotice } from '@/components/shared/notifications/outcome';
import { Input } from '@/components/ui/input';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { classifyLoadError, executeAdminOp } from '@/lib/api';
import { t, type TranslationKey } from '@/lib/i18n';
import type { AdminOpAction, AdminOpExecuteReply, AdminOpImpacts, AdminOpPreviewReply, ConsoleAdminOp, DeviceOpImpact, IssuedJoinToken, SealSegmentReport } from '@/lib/types';

type ForbiddenProps<K extends PropertyKey> = { readonly [P in K]?: never };
type ServerOnlyKeys =
  | 'op' | 'preview' | 'csrfToken' | 'onSettled' | 'expected_confirmation'
  | 'confirmation_token' | 'confirmation_digest' | 'expires_at' | 'ttl_seconds';
type LocalOnlyKeys =
  | 'action' | 'target' | 'impact' | 'expectedText' | 'localTimeoutMs'
  | 'onAcknowledge' | 'onAcknowledged' | 'onOutcomeUncertain' | 'reconciliationMessage';

export interface GuardedServerConfirmationProps extends ForbiddenProps<LocalOnlyKeys | 'onConfirmOverride'> {
  kind: 'server_confirmation';
  open: boolean;
  onOpenChange: (open: boolean) => void;
  op: ConsoleAdminOp;
  preview: AdminOpPreviewReply;
  csrfToken: string;
  /** The server has run it, or may have. */
  onSettled?: () => void;
}

export interface GuardedLocalAcknowledgementProps extends ForbiddenProps<ServerOnlyKeys | 'onConfirmOverride'> {
  kind: 'local_acknowledgement';
  open: boolean;
  onOpenChange: (open: boolean) => void;
  action: string;
  target: string;
  impact: string;
  expectedText: string;
  localTimeoutMs: number;
  onAcknowledge: (signal: AbortSignal) => Promise<void>;
  onAcknowledged?: () => void;
  reconciliationMessage?: string;
  onOutcomeUncertain?: () => void;
}

export type GuardedAdminDialogProps = GuardedServerConfirmationProps | GuardedLocalAcknowledgementProps;

const localDeadlineMs = (timeoutMs: number) =>
  Number.isFinite(timeoutMs) && timeoutMs > 0 ? Date.now() + timeoutMs : null;
const remainingFromDeadline = (deadlineMs: number | null) =>
  deadlineMs === null ? 0 : Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
const serverRemainingSecs = (p: AdminOpPreviewReply) =>
  p.expires_at > 0 ? Math.max(0, p.expires_at - Math.floor(Date.now() / 1000)) : Math.max(0, p.ttl_seconds);

type Check<T> = (value: unknown) => value is T;
type Fact = readonly [label: string, value: string];
interface Consequence {
  text: string;
  facts: Fact[];
}
interface Impact<T> {
  /** One check for each field, so that a missing, wrong or additional value is noticed. */
  fields: { [K in keyof T]-?: Check<T[K]> };
  say: (impact: T, target: string) => Consequence;
}

const text: Check<string> = (v): v is string => typeof v === 'string';
const flag: Check<boolean> = (v): v is boolean => typeof v === 'boolean';
const count: Check<number> = (v): v is number => Number.isSafeInteger(v) && Number(v) >= 0;
const exact: Check<string> = (v): v is string => text(v) && /^\d{1,20}$/.test(v);
const texts: Check<string[]> = (v): v is string[] => Array.isArray(v) && v.every(text);
const tag = <const T extends string | number | boolean>(name: T): Check<T> => (v): v is T => v === name;
const orNull = <T,>(check: Check<T>): Check<T | null> => (v): v is T | null => v === null || check(v);

const say = (key: TranslationKey, values: Record<string, string> = {}, facts: Fact[] = []): Consequence => ({ text: t(key, values), facts });
const fact = (label: TranslationKey, value: string): Fact => [t(label), value];
const digits = (value: string | number) => BigInt(value).toLocaleString('en-US');
const size = (value: string) => t('op.impact_value.bytes', { n: digits(value) });
const atMost = (value: string) => t('op.impact_value.at_most', { value });
const reason = (value: string) => (value.trim() ? [fact('op.impact_value.reason', value)] : []);

const TIME_UNITS: ReadonlyArray<readonly [bigint, TranslationKey]> = [
  [3_600_000n, 'op.impact_value.hours'],
  [60_000n, 'opsView.latency.min'],
  [1_000n, 'opsView.latency.s'],
  [1n, 'opsView.latency.ms'],
];
/** The largest unit that needs no rounding. */
function duration(ms: bigint): string {
  const [unit, key] = TIME_UNITS.find(([length]) => ms % length === 0n)!;
  return t(key, { n: digits(String(ms / unit)) });
}

/** What each server action does. A new action does not compile until it has its text here. */
const IMPACTS: { [A in Exclude<AdminOpAction, 'device_op'>]: Impact<AdminOpImpacts[A]> } = {
  join_token_issue: {
    fields: { role: text, node_bound: flag, ttl_secs: exact, max_uses: count },
    say: (i, target) => say(i.node_bound ? 'op.impact.join_token_issue_node' : 'op.impact.join_token_issue', { target, role: i.role }, [
      fact('op.impact_value.valid_for', duration(BigInt(i.ttl_secs) * 1_000n)),
      fact('op.impact_value.uses', digits(i.max_uses)),
    ]),
  },
  join_token_revoke: { fields: {}, say: () => say('op.impact.join_token_revoke') },
  node_cordon: { fields: { reason: text }, say: (i, target) => say('op.impact.node_cordon', { target }, reason(i.reason)) },
  node_uncordon: { fields: { reason: text }, say: (i, target) => say('op.impact.node_uncordon', { target }, reason(i.reason)) },
  node_drain: { fields: { reason: text }, say: (i, target) => say('op.impact.node_drain', { target }, reason(i.reason)) },
  node_maintenance: { fields: { reason: text }, say: (i, target) => say('op.impact.node_maintenance', { target }, reason(i.reason)) },
  repl_step_down: {
    fields: { group: text, expected_term: exact, drain_timeout_ms: exact },
    say: (i, target) => say('op.impact.repl_step_down', { target }, [
      fact('topology.col_group', i.group),
      fact('op.impact_value.current_term', digits(i.expected_term)),
      fact('op.impact_value.open_writes', atMost(duration(BigInt(i.drain_timeout_ms)))),
    ]),
  },
  repl_promote: {
    fields: { group: text, new_term: exact, min_required_order: exact, peers: texts },
    say: (i, target) => say('op.impact.repl_promote', { target, order: digits(i.min_required_order), term: digits(i.new_term) }, [
      fact('topology.col_group', i.group),
      ...(i.peers.length ? [fact('op.impact_value.voters', [target, ...i.peers].join('\n'))] : []),
    ]),
  },
  repl_reconcile: { fields: {}, say: (_, target) => say('op.impact.repl_reconcile', { target }) },
  gc_trigger: {
    fields: { mark_timeout_ms: exact, dry_run: flag },
    say: (i, target) => say(i.dry_run ? 'op.impact.gc_trigger_dry' : 'op.impact.gc_trigger', { target }, [
      fact('op.impact_value.time_limit', duration(BigInt(i.mark_timeout_ms))),
    ]),
  },
  seal_segment: {
    fields: { dry_run: flag },
    say: (i, target) => say(i.dry_run ? 'op.impact.seal_segment_dry' : 'op.impact.seal_segment', { target }),
  },
  table_split_partition: {
    fields: { split_key_hex: orNull(text), expected_epoch: orNull(exact) },
    say: (i, target) => say('op.impact.table_split_partition', { target }, [
      fact('op.impact_value.split_at', i.split_key_hex ?? t('op.impact_value.split_middle')),
      ...(i.expected_epoch === null ? [] : [fact('op.impact_value.table_version', digits(i.expected_epoch))]),
    ]),
  },
  table_compact_vectors: {
    fields: { all_partitions: flag },
    say: (i, target) => say(i.all_partitions ? 'op.impact.table_compact_vectors_all' : 'op.impact.table_compact_vectors', { target }),
  },
  scrub_iops_set: { fields: { iops_limit: count }, say: (i, target) => say('op.impact.scrub_iops_set', { target, iops: digits(i.iops_limit) }) },
  rebalance_throttle_set: {
    fields: { whole_cluster: flag, mbps: count },
    say: (i, target) => say(i.whole_cluster ? 'op.impact.rebalance_throttle_set_all' : 'op.impact.rebalance_throttle_set', { target, mbps: digits(i.mbps) }),
  },
  rack_drain: { fields: { reason: text }, say: (i, target) => say('op.impact.rack_drain', { target }, reason(i.reason)) },
};

const DEVICE_IMPACTS: { [O in DeviceOpImpact['op']]: Impact<Extract<DeviceOpImpact, { op: O }>> } = {
  grow: {
    fields: { op: tag('grow'), device: count, capacity_bytes: orNull(exact) },
    say: (i, target) => i.capacity_bytes === null
      ? say('op.impact.device_grow', { target, device: String(i.device) })
      : say('op.impact.device_grow_to', { target, device: String(i.device), bytes: size(i.capacity_bytes) }),
  },
  join: {
    fields: { op: tag('join'), candidate: exact, capacity_bytes: orNull(exact) },
    say: (i, target) => i.capacity_bytes === null
      ? say('op.impact.device_join', { target, candidate: i.candidate })
      : say('op.impact.device_join_new', { target, candidate: i.candidate, bytes: size(i.capacity_bytes) }),
  },
  replace: {
    fields: { op: tag('replace'), device: count, candidate: exact, capacity_bytes: orNull(exact) },
    say: (i, target) => say('op.impact.device_replace', { target, device: String(i.device), candidate: i.candidate },
      i.capacity_bytes === null ? [] : [fact('op.impact_value.capacity', size(i.capacity_bytes))]),
  },
  remove: { fields: { op: tag('remove'), device: count }, say: (i, target) => say('op.impact.device_remove', { target, device: String(i.device) }) },
  drain: {
    fields: { op: tag('drain'), device: orNull(count), timeout_ms: orNull(exact) },
    say: (i, target) => {
      const limit = i.timeout_ms === null ? [] : [fact('op.impact_value.time_limit', duration(BigInt(i.timeout_ms)))];
      if (i.device !== null) return say('op.impact.device_remove', { target, device: String(i.device) }, limit);
      // Without a time limit the node only changes its state, as in the action node_drain.
      return say(i.timeout_ms === null ? 'op.impact.node_drain' : 'op.impact.device_drain_node', { target }, limit);
    },
  },
};

/** Whether a value from the server has exactly these fields. */
function fits(value: unknown, fields: Record<string, Check<unknown>>): boolean {
  if (typeof value !== 'object' || value === null) return false;
  const checks = Object.entries(fields);
  return Object.keys(value).length === checks.length
    && checks.every(([name, check]) => Object.hasOwn(value, name) && check((value as Record<string, unknown>)[name]));
}

/** Null if the preview is not about this action or does not carry exactly the values it needs. */
export function consequenceOf(op: ConsoleAdminOp, preview: AdminOpPreviewReply): Consequence | null {
  const impact: unknown = preview.impact;
  if (preview.action !== op.action || typeof impact !== 'object' || impact === null) return null;
  // The text must not call a real run a test run, or the other way round.
  if ('dry_run' in op && 'dry_run' in impact && impact.dry_run !== op.dry_run) return null;
  const device = 'op' in impact && text(impact.op) && Object.hasOwn(DEVICE_IMPACTS, impact.op) ? (impact.op as DeviceOpImpact['op']) : null;
  const known = op.action !== 'device_op' ? IMPACTS[op.action] : device && DEVICE_IMPACTS[device];
  if (!known) return null;
  // The checks of this very entry prove the type that its text takes.
  return fits(impact, known.fields) ? known.say(impact as never, preview.target) : null;
}

const actionText = (op: ConsoleAdminOp) => {
  const action = t(`op.action.${op.action}` satisfies TranslationKey);
  return 'dry_run' in op && op.dry_run ? t('op.dry_run', { action }) : action;
};

/** The kind of run that a person has to know about: a test run does not do what its name says. */
function operationMode(op: ConsoleAdminOp): string | undefined {
  if ('dry_run' in op && op.dry_run) return t('notify.mode_test');
  // Only a seal is offered as both, so only its real run needs a name.
  return op.action === 'seal_segment' ? t('opsView.placement.seal_real') : undefined;
}

const SEAL_INVENTORY = { indexed_slabs: exact, sealed_slabs_total: exact, sealed_bytes_total: exact };

/** Null if `payload_json` is missing, malformed or has other fields. */
function payloadOf<T>(json: string | null | undefined, fields: { [K in keyof T]-?: Check<unknown> }): T | null {
  try {
    const payload: unknown = JSON.parse(json ?? '');
    return fits(payload, fields) ? (payload as T) : null;
  } catch {
    return null;
  }
}

/** Null if there is no report of the submitted mode. */
function sealReport(dryRun: boolean, json: string | null | undefined): SealSegmentReport | null {
  const change = dryRun ? tag('0') : exact;
  return payloadOf<SealSegmentReport>(json, {
    segments_sealed: change,
    bytes_sealed: change,
    compacted_slabs: change,
    reclaimed_bytes: change,
    inventory: (v): v is SealSegmentReport['inventory'] => (dryRun ? fits(v, SEAL_INVENTORY) : v === null),
  });
}

/** What an accepted seal did or found, in the counts of its report. Without one, a person has to check the node. */
function sealNotice(operation: Operation, dryRun: boolean, { audit_seq: audit, detail, payload_json: json }: AdminOpExecuteReply): Notice {
  const report = sealReport(dryRun, json);
  if (!report) return { ...doneNotice(operation, { audit, note: t('op.seal.unavailable'), detail }), tone: 'warning' };
  if (report.inventory) {
    return doneNotice(operation, {
      audit,
      note: t('op.seal.dry'),
      rows: [
        fact('op.seal.indexed', digits(report.inventory.indexed_slabs)),
        fact('op.seal.closed_total', digits(report.inventory.sealed_slabs_total)),
        fact('op.seal.bytes_total', digits(report.inventory.sealed_bytes_total)),
      ],
    });
  }
  const did = (value: string, yes: TranslationKey, no: TranslationKey) => t(BigInt(value) > 0n ? yes : no);
  return doneNotice(operation, {
    audit,
    note: `${did(report.segments_sealed, 'op.seal.closed', 'op.seal.not_closed')} ${did(report.compacted_slabs, 'op.seal.compacted', 'op.seal.not_compacted')}`,
    rows: [
      fact('op.seal.closed_now', digits(report.segments_sealed)),
      fact('op.seal.bytes_now', digits(report.bytes_sealed)),
      fact('op.seal.compacted_now', digits(report.compacted_slabs)),
      fact('op.seal.freed_now', digits(report.reclaimed_bytes)),
    ],
  });
}

const isHex = (value: string | undefined, length: number) =>
  value?.length === length && [...value].every((digit) => '0123456789abcdef'.includes(digit));

/** Null if there is no token that was issued as submitted. */
function issuedJoinToken(op: ConsoleAdminOp & { action: 'join_token_issue' }, json: string | null | undefined): IssuedJoinToken | null {
  const summary = {
    token_id: text,
    role: tag(op.role),
    ...(op.node_hint && { node_hint: tag(op.node_hint) }),
    created_by: text,
    created_at_ms: count,
    expires_at_ms: count,
    max_uses: op.max_uses === undefined ? count : tag(op.max_uses),
    used_count: tag(0),
    revoked: tag(false),
  };
  const issued = payloadOf<IssuedJoinToken>(json, { token: text, summary: (v): v is IssuedJoinToken['summary'] => fits(v, summary) });
  if (!issued) return null;
  // Not with a regular expression: `RegExp.input` would keep the token.
  const [form, id, secret, pin, ...more] = issued.token.split('.');
  const whole = form === 'gjt1' && isHex(id, 32) && isHex(secret, 32) && isHex(pin, 64) && !more.length;
  return whole && id === issued.summary.token_id ? issued : null;
}

/** An unreadable answer to a token request is no answer: the token may exist, and the error could quote it. */
async function readable(answer: Promise<AdminOpExecuteReply>): Promise<AdminOpExecuteReply> {
  try {
    const reply = await answer;
    if (typeof reply?.ok === 'boolean') return reply;
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
  }
  throw new TypeError('Unreadable answer');
}

function Detail({ label, children, className = 'font-code' }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-line py-2 text-ink last:border-b-0">
      <span className="max-w-2/3 shrink-0 text-ink3">{label}</span>
      <span className={`text-right wrap-anywhere ${className}`}>{children}</span>
    </div>
  );
}

/** Asks before an action runs. How it ended is told by the notifications, never in here. */
export function GuardedAdminDialog(props: GuardedAdminDialogProps) {
  const { open, onOpenChange, kind } = props;
  const isServer = kind === 'server_confirmation';
  const { done, failed, notify } = useNotifications();
  const serverPreview = isServer ? props.preview : null;
  const consequence = isServer ? consequenceOf(props.op, props.preview) : null;
  const localAction = isServer ? null : props.action;
  const localTarget = isServer ? null : props.target;
  const localExpectedText = isServer ? null : props.expectedText;
  const localTimeoutMs = isServer ? 0 : props.localTimeoutMs;

  const [confirmText, setConfirmText] = React.useState('');
  // A new token waits in the ref until the confirmation has closed and given the focus back.
  const issuedRef = React.useRef<IssuedJoinToken | null>(null);
  const [issued, setIssued] = React.useState<IssuedJoinToken | null>(null);
  const { loading: busy, reset: resetAction, run } = useAsyncAction();
  const localDeadlineRef = React.useRef<number | null>(open && !isServer ? localDeadlineMs(props.localTimeoutMs) : null);
  const [remainingSecs, setRemainingSecs] = React.useState(() =>
    !open ? 0 : serverPreview ? serverRemainingSecs(serverPreview) : remainingFromDeadline(localDeadlineRef.current),
  );

  React.useLayoutEffect(() => {
    setConfirmText('');
    resetAction();
    if (!open) {
      localDeadlineRef.current = null;
      setRemainingSecs(0);
      return;
    }
    if (serverPreview) {
      localDeadlineRef.current = null;
      setRemainingSecs(serverRemainingSecs(serverPreview));
      const timer = setInterval(() => setRemainingSecs((prev) => (serverPreview.expires_at > 0 ? serverRemainingSecs(serverPreview) : Math.max(0, prev - 1))), 1000);
      return () => clearInterval(timer);
    }
    const deadline = localDeadlineMs(localTimeoutMs);
    localDeadlineRef.current = deadline;
    setRemainingSecs(remainingFromDeadline(deadline));
    if (deadline === null) return;
    const timer = setInterval(() => {
      const next = remainingFromDeadline(deadline);
      setRemainingSecs(next);
      if (next <= 0) clearInterval(timer);
    }, 1000);
    return () => clearInterval(timer);
  }, [open, kind, serverPreview, localAction, localTarget, localExpectedText, localTimeoutMs, resetAction]);

  // Without knowing what it would do, nobody can confirm it.
  if (isServer && !consequence) return null;

  const actionLabel = isServer ? actionText(props.op) : t(`op.action.${props.action}`, props.action);
  const targetLabel = serverPreview?.target ?? props.target;
  const expected = serverPreview?.expected_confirmation ?? props.expectedText ?? '';
  const expired = remainingSecs <= 0;
  const reconciliationMessage = isServer ? undefined : props.reconciliationMessage;
  const canSubmit = !busy && !expired && !reconciliationMessage && expected.length > 0 && confirmText.trim() === expected;

  async function handleConfirm(event: React.MouseEvent<HTMLButtonElement>) {
    event.preventDefault();
    if (!canSubmit) return;
    const operation: Operation = { action: actionLabel, target: targetLabel };
    const issues = props.kind === 'server_confirmation' && props.op.action === 'join_token_issue';
    const onError = (error: unknown) => {
      const uncertain = classifyLoadError(error) === 'network';
      onOpenChange(false);
      failed(operation, error, issues && uncertain ? { note: t('op.join_token.uncertain') } : undefined);
      if (!uncertain) return;
      if (props.kind === 'server_confirmation') props.onSettled?.();
      else props.onOutcomeUncertain?.();
    };
    if (props.kind === 'server_confirmation') {
      const { op } = props;
      operation.mode = operationMode(op);
      await run(
        (signal) => {
          const answer = executeAdminOp(op, props.preview.confirmation_token, confirmText.trim(), props.csrfToken, { signal });
          return issues ? readable(answer) : answer;
        },
        {
          onSuccess: (reply) => {
            const { ok, audit_seq: audit, detail } = reply;
            onOpenChange(false);
            // `payload_json` can hold a new token: it never goes into a notification as it is.
            if (!ok) failed(operation, null, { audit, detail });
            else if (op.action === 'join_token_issue') {
              issuedRef.current = issuedJoinToken(op, reply.payload_json);
              if (issuedRef.current) done(operation, { audit });
              else notify({ ...doneNotice(operation, { audit, note: t('op.join_token.unavailable') }), tone: 'warning' });
            } else if (op.action === 'seal_segment') notify(sealNotice(operation, op.dry_run, reply));
            else done(operation, { audit, detail });
            props.onSettled?.();
          },
          onError,
        },
      );
      return;
    }
    if (remainingFromDeadline(localDeadlineRef.current) <= 0) {
      setRemainingSecs(0);
      return;
    }
    await run((signal) => props.onAcknowledge(signal), {
      onSuccess: () => {
        onOpenChange(false);
        done(operation);
        props.onAcknowledged?.();
      },
      onError,
    });
  }

  return (
    <>
      {/* Once it runs, only its end closes the dialog. */}
      <AlertDialog open={open} onOpenChange={(next) => (next || !busy) && onOpenChange(next)}>
        <AlertDialogContent
          onCloseAutoFocus={() => {
            setIssued(issuedRef.current);
            issuedRef.current = null;
          }}
        >
          <AlertDialogHeader>
            <AlertDialogTitle>{actionLabel}</AlertDialogTitle>
            <AlertDialogDescription className="wrap-anywhere">{consequence?.text ?? props.impact}</AlertDialogDescription>
          </AlertDialogHeader>

          <div className="space-y-3">
            <div className={isServer ? 'text-sm text-ink2' : 'rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn'}>
              {t(isServer ? 'op.assurance_server' : 'op.assurance_local')}
            </div>
            <div className="rounded-lg border border-line px-3 py-1 text-sm">
              <Detail label={t('op.target')} className="font-code font-semibold">{targetLabel}</Detail>
              {consequence?.facts.map(([label, value]) => (
                <Detail key={label} label={label} className="whitespace-pre-wrap tabular-nums">{value}</Detail>
              ))}
              {serverPreview && <Detail label={t('op.digest')}>{serverPreview.confirmation_digest}</Detail>}
              <Detail label={t(isServer ? 'op.token_ttl' : 'op.local_timeout')} className={expired ? 'tabular-nums font-semibold text-bad' : 'tabular-nums font-semibold'}>
                {remainingSecs}s
              </Detail>
            </div>
            <div className="space-y-2">
              <label htmlFor="guarded-admin-confirm-input" className="block text-sm font-medium text-ink">
                {t('op.type_target')}: <code className="font-code wrap-anywhere">{expected}</code>
              </label>
              <Input id="guarded-admin-confirm-input" value={confirmText} onChange={(e) => setConfirmText(e.target.value)} placeholder={expected} autoComplete="off" spellCheck={false} disabled={busy} />
            </div>
            {(expired || reconciliationMessage) && (
              <div role="alert" className="rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn">
                {reconciliationMessage ?? t(isServer ? 'op.token_expired' : 'op.local_timeout_expired')}
              </div>
            )}
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>{t('op.cancel')}</AlertDialogCancel>
            <AlertDialogAction variant={isServer && 'dry_run' in props.op && props.op.dry_run ? 'primary' : 'danger'} disabled={!canSubmit} loading={busy} onClick={handleConfirm}>{actionLabel}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      {issued && <IssuedJoinTokenDialog issued={issued} onClose={() => setIssued(null)} />}
    </>
  );
}
