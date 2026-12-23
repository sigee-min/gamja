import * as React from 'react';
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog';
import { Input } from '@/components/ui/input';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, executeAdminOp, previewAdminOp, RequestTimeoutError } from '@/lib/api';
import { t, type TranslationKey } from '@/lib/i18n';
import type { AdminOpAction, AdminOpExecuteReply, AdminOpImpacts, AdminOpPreviewReply, ConsoleAdminOp, DeviceOpImpact } from '@/lib/types';

type ForbiddenProps<K extends PropertyKey> = { readonly [P in K]?: never };
type ServerOnlyKeys =
  | 'op' | 'preview' | 'csrfToken' | 'onExecuted' | 'expected_confirmation'
  | 'confirmation_token' | 'confirmation_digest' | 'expires_at' | 'ttl_seconds';
type LocalOnlyKeys =
  | 'action' | 'target' | 'impact' | 'expectedText' | 'localTimeoutMs'
  | 'onAcknowledge' | 'onAcknowledged' | 'reconciliationMessage';

export interface GuardedServerConfirmationProps extends ForbiddenProps<LocalOnlyKeys | 'onConfirmOverride'> {
  kind: 'server_confirmation';
  open: boolean;
  onOpenChange: (open: boolean) => void;
  op: ConsoleAdminOp;
  preview: AdminOpPreviewReply;
  csrfToken: string;
  onExecuted?: (reply: AdminOpExecuteReply) => void;
  onOutcomeUncertain?: () => void;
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
const tag = <const T extends string>(name: T): Check<T> => (v): v is T => v === name;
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

/** Null if the preview is not about this action or does not carry exactly the values it needs. */
function consequenceOf(op: ConsoleAdminOp, preview: AdminOpPreviewReply): Consequence | null {
  const impact: unknown = preview.impact;
  if (preview.action !== op.action || typeof impact !== 'object' || impact === null) return null;
  const device = 'op' in impact && text(impact.op) && Object.hasOwn(DEVICE_IMPACTS, impact.op) ? (impact.op as DeviceOpImpact['op']) : null;
  const known = op.action !== 'device_op' ? IMPACTS[op.action] : device && DEVICE_IMPACTS[device];
  if (!known) return null;
  const checks = Object.entries<Check<unknown>>(known.fields);
  const fits = Object.keys(impact).length === checks.length
    && checks.every(([name, check]) => Object.hasOwn(impact, name) && check((impact as Record<string, unknown>)[name]));
  // The checks of this very entry have just proved the type that its text takes.
  return fits ? known.say(impact as never, preview.target) : null;
}

function Detail({ label, children, className = 'font-code' }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-line py-2 text-ink last:border-b-0">
      <span className="max-w-2/3 shrink-0 text-ink3">{label}</span>
      <span className={`text-right wrap-anywhere ${className}`}>{children}</span>
    </div>
  );
}

export function GuardedAdminDialog(props: GuardedAdminDialogProps) {
  const { open, onOpenChange, kind } = props;
  const isServer = kind === 'server_confirmation';
  // A preview that this dialog had to ask for again replaces only the one it was opened with.
  const [renewed, setRenewed] = React.useState<{ from: AdminOpPreviewReply; preview: AdminOpPreviewReply } | null>(null);
  const cancelRef = React.useRef<HTMLButtonElement>(null);
  const contentRef = React.useRef<HTMLDivElement>(null);
  const serverPreview = !isServer ? null : renewed?.from === props.preview ? renewed.preview : props.preview;
  const consequence = isServer ? consequenceOf(props.op, serverPreview!) : null;
  const refused = isServer && !consequence;
  const localAction = isServer ? null : props.action;
  const localTarget = isServer ? null : props.target;
  const localExpectedText = isServer ? null : props.expectedText;
  const localTimeoutMs = isServer ? 0 : props.localTimeoutMs;

  const [confirmText, setConfirmText] = React.useState('');
  // The answer to an operation that the server ran and did not complete. It stays until the dialog closes.
  const [failure, setFailure] = React.useState<AdminOpExecuteReply | null>(null);
  const action = useAsyncAction({
    mapError: (err) => {
      if (err instanceof RequestTimeoutError) return t(isServer ? 'op.err_timeout' : 'op.err_local_timeout');
      const denied = err instanceof ApiError && (err.status === 401 || err.status === 403);
      return t(isServer ? (denied ? 'op.err_permission' : 'op.err_rejected') : (denied ? 'op.err_local_permission' : 'op.err_local_failed'));
    },
  });
  const { reset: resetAction } = action;
  const localDeadlineRef = React.useRef<number | null>(open && !isServer ? localDeadlineMs(props.localTimeoutMs) : null);
  const [remainingSecs, setRemainingSecs] = React.useState(() =>
    !open ? 0 : serverPreview ? serverRemainingSecs(serverPreview) : remainingFromDeadline(localDeadlineRef.current),
  );

  React.useLayoutEffect(() => {
    setConfirmText('');
    setFailure(null);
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

  const actionLabel = isServer ? t(`op.action.${props.op.action}` satisfies TranslationKey) : t(`op.action.${props.action}`, props.action);
  const targetLabel = serverPreview?.target ?? props.target;
  const impactText = !isServer ? props.impact : consequence ? consequence.text : t('op.preview_unfit');
  const expected = serverPreview?.expected_confirmation ?? props.expectedText ?? '';
  const expired = remainingSecs <= 0;
  const busy = action.loading;
  const reconciliationMessage = isServer ? undefined : props.reconciliationMessage;
  const requiresReconciliation = action.timedOut || Boolean(reconciliationMessage);
  const error = reconciliationMessage ?? action.error;
  const canSubmit = !refused && !busy && !expired && !requiresReconciliation && expected.length > 0 && confirmText.trim() === expected;

  async function handleRenew(event: React.MouseEvent<HTMLButtonElement>) {
    event.preventDefault();
    if (props.kind !== 'server_confirmation' || busy) return;
    const from = props.preview;
    await action.run((signal) => previewAdminOp(props.op, props.csrfToken, { signal }), {
      mapError: (err) => t(err instanceof ApiError && (err.status === 401 || err.status === 403) ? 'admin_op.auth_required' : 'admin_op.preview_failed'),
      onSuccess: (preview) => {
        setRenewed({ from, preview });
        cancelRef.current?.focus();
      },
    });
  }

  async function handleConfirm(event: React.MouseEvent<HTMLButtonElement>) {
    event.preventDefault();
    if (!canSubmit) return;
    const onError = (err: unknown) => {
      if (err instanceof RequestTimeoutError) props.onOutcomeUncertain?.();
    };
    if (props.kind === 'server_confirmation') {
      await action.run(
        (signal) => executeAdminOp(props.op, serverPreview!.confirmation_token, confirmText.trim(), props.csrfToken, { signal }),
        {
          onSuccess: (reply) => {
            if (reply.ok) onOpenChange(false);
            else {
              setFailure(reply);
              // The preview may have been scrolled; its result starts at the top.
              contentRef.current!.scrollTop = 0;
            }
            props.onExecuted?.(reply);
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
    await action.run((signal) => props.onAcknowledge(signal), {
      onSuccess: () => {
        props.onAcknowledged?.();
        onOpenChange(false);
      },
      onError,
    });
  }

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      {/* A failure can be long: Close stays in view, and where it would meet its notification, the dialog ends above it. */}
      <AlertDialogContent ref={contentRef} className={failure ? 'flex flex-col max-[82rem]:top-[calc(50%-4.5rem)] max-[82rem]:max-h-[calc(100dvh-11rem)]' : undefined}>
        <AlertDialogHeader>
          <AlertDialogTitle>{actionLabel}</AlertDialogTitle>
          {failure ? (
            <AlertDialogDescription key="failure" role="alert" className="rounded-lg border border-bad bg-bad-soft px-3 py-2 text-bad">
              {t('op.incomplete')}
            </AlertDialogDescription>
          ) : (
            <AlertDialogDescription className="wrap-anywhere">{impactText}</AlertDialogDescription>
          )}
        </AlertDialogHeader>

        {failure ? (
          <div className="space-y-3 text-sm">
            <div className="rounded-lg border border-line px-3 py-1">
              <Detail label={t('op.target')} className="font-code font-semibold">{targetLabel}</Detail>
              <Detail label={t('op.audit_entry')} className="font-code">#{failure.audit_seq}</Detail>
            </div>
            <div>
              <div className="text-ink3">{t('op.server_detail')}</div>
              <p lang="en" className="mt-1 rounded-lg bg-sunk px-3 py-2 font-code whitespace-pre-wrap text-ink wrap-anywhere">{failure.detail}</p>
            </div>
          </div>
        ) : refused ? (
          (action.error || renewed?.from === props.preview) && (
            <div role="alert" className="rounded-lg border border-bad bg-bad-soft px-3 py-2 text-sm text-bad">
              {action.error ?? t('op.preview_unfit_again')}
            </div>
          )
        ) : (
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
            {(expired || error) && (
              <div role="alert" className={requiresReconciliation ? 'rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn' : 'rounded-lg border border-bad bg-bad-soft px-3 py-2 text-sm text-bad'}>
                {requiresReconciliation ? error : expired ? t(isServer ? 'op.token_expired' : 'op.local_timeout_expired') : error}
              </div>
            )}
          </div>
        )}
        <AlertDialogFooter className={failure ? 'sticky -bottom-6 -mb-6 bg-card pt-2 pb-6' : undefined}>
          {failure ? (
            <AlertDialogCancel key="close" autoFocus>{t('common.close')}</AlertDialogCancel>
          ) : (
            <AlertDialogCancel ref={cancelRef} disabled={busy && !refused}>{t('op.cancel')}</AlertDialogCancel>
          )}
          {failure ? null : refused ? (
            <AlertDialogAction loading={busy} onClick={handleRenew}>{t('op.preview_renew')}</AlertDialogAction>
          ) : (
            <AlertDialogAction variant="danger" disabled={!canSubmit} loading={busy} onClick={handleConfirm}>{actionLabel}</AlertDialogAction>
          )}
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
