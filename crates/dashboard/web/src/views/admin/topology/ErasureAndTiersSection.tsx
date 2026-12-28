import * as React from 'react';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { FormField } from '@/components/shared/FormField';
import { ageText, SkeletonLines } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { byteText, number, percent } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  AgentCardView,
  ConsoleAdminOp,
  DoctorCheckItem,
  ErasureStatus,
  PreflightReport,
} from '@/lib/types';
import { cn } from '@/lib/utils';

/** Why repair, cleanup and leader changes are off, for the one place that says so. */
export type ActionsOff =
  | { reason: 'direct' | 'loading' }
  | { reason: 'denied'; subjects: string[] }
  /** `loadedAt` is the oldest of the reports, null if one never came. */
  | { reason: 'failed'; subjects: string[]; loadedAt: number | null }
  | { reason: 'unready'; checks: DoctorCheckItem[] };

export interface ErasureAndTiersSectionProps {
  clusterId: string;
  agents: AgentCardView[];
  resolvedErasure: ErasureStatus | undefined;
  /** Without a report: it failed, rather than being on its way. */
  erasureFailed?: boolean;
  canOperate: boolean;
  /** Set as long as `canOperate` is not. */
  off: ActionsOff | null;
  /** How old the reports behind the protection card are, for those that came or are on their way. */
  ages?: React.ReactNode[];
  preflight: PreflightReport | null;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function ErasureAndTiersSection(props: ErasureAndTiersSectionProps) {
  return (
    <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-2">
      <ProtectionCard
        erasure={props.resolvedErasure}
        failed={props.erasureFailed}
        direct={props.off?.reason === 'direct'}
        preflight={props.preflight}
        ages={props.ages}
      />
      <RepairCard {...props} />
    </div>
  );
}

/** What the cluster survives, and whether it is ready for maintenance. */
function ProtectionCard({
  erasure,
  failed,
  direct,
  preflight,
  ages = [],
}: {
  erasure: ErasureStatus | undefined;
  failed?: boolean;
  /** There is no controller, so no report was asked for. */
  direct: boolean;
  preflight: PreflightReport | null;
  ages?: React.ReactNode[];
}) {
  const failing = preflight?.checks.filter((check) => check.status !== 'pass') ?? [];
  const hint = erasure?.resolution.upgrade_blocked_reason || erasure?.resolution.next_upgrade_hint;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('opsView.placement.protection')}</CardTitle>
        {preflight && (
          <StatusLabel
            state={preflight.ready ? 'ready' : 'warning'}
            label={preflight.ready ? undefined : t('opsView.placement.not_ready')}
          />
        )}
      </CardHeader>
      <CardContent className="space-y-4">
        {failing.length > 0 && (
          <ul className="space-y-2" aria-label={t('opsView.placement.preflight')}>
            {failing.map((check) => (
              <li key={check.id}>
                <span className="font-semibold">{check.summary}</span>{' '}
                <span className="text-ink2">{check.remediation}</span>
              </li>
            ))}
          </ul>
        )}
        {erasure ? (
          <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2">
            <dt className="text-ink3">{t('opsView.placement.survives')}</dt>
            <dd className="font-semibold tabular-nums">
              {t('opsView.placement.survives_value', {
                nodes: number(erasure.node_tolerance),
                replicas: number(erasure.resolution.tier1_replicas),
              })}
            </dd>
            <dt className="text-ink3">{t('opsView.placement.scheme')}</dt>
            <dd className="font-code">{erasure.parity_layout}</dd>
            <dt className="text-ink3">{t('opsView.placement.chosen')}</dt>
            <dd>{t(erasure.policy === 'auto' ? 'opsView.placement.auto' : 'opsView.placement.manual')}</dd>
          </dl>
        ) : direct ? (
          <p className="text-ink2">{t('opsView.placement.needs_controller')}</p>
        ) : failed ? (
          <p className="text-ink3">{t('opsView.not_reported')}</p>
        ) : (
          <SkeletonLines />
        )}
        {hint && <p className="text-ink2">{hint}</p>}
        {ages.length > 0 && <div className="text-xs text-ink3">{ages}</div>}
      </CardContent>
    </Card>
  );
}

interface NodeChoice {
  clusterId: string;
  id: string;
  /** The last choice, and why it no longer counts. */
  dropped?: { id: string; reason: 'gone' | 'shared' | 'cluster' };
}

/**
 * The node that an operator chose for the repair actions. It is held by ID, so a new order does
 * not move it. When the ID stops naming exactly one node of the same cluster, the choice is
 * dropped and stays dropped: nothing but a new choice sets a target again.
 */
function useTargetNode(clusterId: string, agents: AgentCardView[]) {
  const reports = (id: string) => agents.filter((agent) => agent.node_id === id).length;
  const nodes = agents
    .filter(({ node_id: id }) => id.trim() && reports(id) === 1)
    .sort((a, b) => a.node_id.localeCompare(b.node_id, undefined, { numeric: true }));
  const [choice, setChoice] = React.useState<NodeChoice>({
    clusterId,
    id: agents.length === 1 && nodes.length === 1 ? nodes[0].node_id : '',
  });
  const { id } = choice;
  const target = nodes.find((node) => node.node_id === id);
  const moved = choice.clusterId !== clusterId;
  if (id && (moved || !target)) {
    const reason = moved ? 'cluster' : reports(id) > 1 ? 'shared' : 'gone';
    setChoice({ clusterId, id: '', dropped: { id, reason } });
  }
  return {
    nodes,
    target,
    dropped: choice.dropped,
    choose: (next: string) => setChoice({ clusterId, id: next }),
  };
}

/** A long ID wraps in the list. The closed field has one line and cuts it; the note has it in full. */
function NodeName({ node }: { node: AgentCardView }) {
  return (
    <span className="flex min-w-0 items-center gap-3">
      <span className="min-w-0 overflow-hidden font-code text-ellipsis wrap-anywhere">
        {node.node_id}
      </span>{' '}
      <StatusLabel state={node.node_state} />
    </span>
  );
}

/**
 * Closing a segment starts as a test run. A real run has to be chosen each time: the choice ends
 * when it is used, and with the node, which is the key of this form.
 */
function SealForm({ disabled, onStart }: { disabled: boolean; onStart: (dryRun: boolean) => void }) {
  const [dryRun, setDryRun] = React.useState(true);
  const name = React.useId();
  const modes = [
    { dry: true, label: t('notify.mode_test'), hint: t('opsView.placement.seal_dry_hint') },
    { dry: false, label: t('opsView.placement.seal_real'), hint: t('opsView.placement.seal_real_hint') },
  ];
  return (
    <fieldset disabled={disabled} className="border-t border-line pt-4">
      <legend className="float-left mb-1 font-medium">{t('op.action.seal_segment')}</legend>
      <div className="clear-both">
        {modes.map(({ dry, label, hint }) => (
          <label key={label} className="flex cursor-pointer gap-3 py-2 has-disabled:cursor-not-allowed">
            <input
              type="radio"
              name={name}
              checked={dryRun === dry}
              onChange={() => setDryRun(dry)}
              className="mt-0.5 shrink-0"
            />
            <span>
              {label} <span className="block text-ink2">{hint}</span>
            </span>
          </label>
        ))}
      </div>
      <Button
        className="mt-2"
        onClick={() => {
          onStart(dryRun);
          setDryRun(true);
        }}
      >
        {t(dryRun ? 'opsView.placement.seal_dry_start' : 'op.action.seal_segment')}
      </Button>
    </fieldset>
  );
}

/** The checks of the controller by name; one that this console does not know keeps its own words. */
const checkName = ({ id, summary }: DoctorCheckItem) => t(`opsView.check.${id}`, summary);

/**
 * Says why the actions are off and what to do. The region stays, and only its sentences change
 * with the reason, so that a refresh is not read out again. The age, which every refresh
 * changes, stands outside of it.
 */
function OffNote({ id, off }: { id: string; off: ActionsOff | null }) {
  const values = {
    subjects: off && 'subjects' in off ? off.subjects.join(', ') : '',
    checks: off?.reason === 'unready' ? off.checks.map(checkName).join(', ') : '',
  };
  const unnamed = off?.reason === 'unready' && !values.checks;
  const loud = off?.reason === 'failed' || off?.reason === 'unready';
  const boxed = off && off.reason !== 'loading';
  return (
    <div
      id={id}
      className={cn(
        !off && 'mb-0',
        boxed && 'rounded-lg border px-3 py-2 wrap-anywhere',
        boxed && (loud ? 'border-warn bg-warn-soft' : 'border-line bg-sunk'),
      )}
    >
      <div role="status">
        {boxed && (
          <p className={cn('font-semibold', loud && 'text-warn')}>{t('opsView.placement.off')}</p>
        )}
        {off && <p>{t(`opsView.placement.off_${unnamed ? 'unnamed' : off.reason}`, values)}</p>}
      </div>
      {off?.reason === 'failed' && (
        <p className="text-ink2">
          {off.loadedAt === null
            ? t('opsView.placement.off_never')
            : t('opsView.placement.off_age', { age: ageText(off.loadedAt) })}
        </p>
      )}
    </div>
  );
}

/** Copies that need repair, and where the bytes lie. */
function RepairCard({
  clusterId,
  agents,
  canOperate,
  off,
  onTriggerAdminOp,
}: ErasureAndTiersSectionProps) {
  const { nodes, target, dropped, choose } = useTargetNode(clusterId, agents);
  const unlisted = agents.length - nodes.length;
  const noteId = React.useId();
  const offId = React.useId();
  const sum = (pick: (agent: AgentCardView) => number | undefined) =>
    agents.reduce((total, agent) => total + (pick(agent) ?? 0), 0);

  const hot = sum((a) => a.replication?.local_shard_bytes);
  const committed = sum((a) => a.disk.committed_bytes);
  const hotPct = percent(hot, committed);
  const coldPct = committed > 0 ? 100 - hotPct : 0;
  const tiers = [
    { label: t('opsView.placement.hot'), bytes: hot, pct: hotPct },
    { label: t('opsView.placement.cold'), bytes: Math.max(0, committed - hot), pct: coldPct },
  ];
  const checked = agents.some((a) => a.replication?.last_reconcile);
  const stripes = [
    { key: 'degraded', tone: 'text-warn', n: sum((a) => a.replication?.last_reconcile?.stripes_degraded) },
    { key: 'lost', tone: 'text-bad', n: sum((a) => a.replication?.last_reconcile?.stripes_unrecoverable) },
    { key: 'repaired', tone: '', n: sum((a) => a.replication?.last_reconcile?.stripes_repaired) },
    { key: 'healthy', tone: '', n: sum((a) => a.replication?.last_reconcile?.stripes_healthy) },
  ] as const;

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('opsView.placement.repair')}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {checked ? (
          <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 tabular-nums">
            {stripes.map(({ key, n, tone }) => (
              <div key={key} className="contents">
                <dt className="text-ink3">{t(`opsView.placement.stripes_${key}`)}</dt>
                <dd className={n > 0 && tone ? `font-semibold ${tone}` : undefined}>{number(n)}</dd>
              </div>
            ))}
          </dl>
        ) : (
          <p className="text-ink3">{t('opsView.placement.never_scrubbed')}</p>
        )}
        <div className="space-y-3 border-t border-line pt-4">
          <OffNote id={offId} off={off} />
          <FormField label={t('opsView.placement.node')}>
            {(control) => (
              <Select
                value={target?.node_id ?? ''}
                onValueChange={choose}
                disabled={nodes.length === 0}
              >
                <SelectTrigger {...control} aria-describedby={`${offId} ${noteId}`}>
                  <SelectValue placeholder={t('opsView.placement.choose_node')}>
                    {target && <NodeName node={target} />}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent className="max-w-(--radix-select-content-available-width)">
                  {nodes.map((node) => (
                    <SelectItem key={node.node_id} value={node.node_id}>
                      <NodeName node={node} />
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
          </FormField>
          <div id={noteId} role="status" className="space-y-1 wrap-anywhere text-ink2">
            {target ? (
              <p>{t('opsView.placement.runs_on', { node: target.node_id })}</p>
            ) : dropped ? (
              <p className="rounded-lg border border-warn bg-warn-soft px-3 py-2 text-warn">
                {t(`opsView.placement.dropped_${dropped.reason}`, { node: dropped.id })}
              </p>
            ) : (
              <p>{t(agents.length > 0 ? 'opsView.placement.runs_on_choice' : 'opsView.health.no_nodes')}</p>
            )}
            {unlisted > 0 && <p>{t('opsView.placement.unlisted', { n: unlisted })}</p>}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              disabled={!canOperate || !target}
              onClick={() =>
                target &&
                onTriggerAdminOp({ action: 'repl_reconcile', target_node_id: target.node_id })
              }
            >
              {t('opsView.placement.scrub')}
            </Button>
            <Button
              disabled={!canOperate || !target}
              onClick={() =>
                target &&
                onTriggerAdminOp({
                  action: 'gc_trigger',
                  target_node_id: target.node_id,
                  dry_run: false,
                })
              }
            >
              {t('opsView.placement.gc')}
            </Button>
          </div>
        </div>
        <SealForm
          key={target?.node_id ?? ''}
          disabled={!canOperate || !target}
          onStart={(dry_run) =>
            target &&
            onTriggerAdminOp({ action: 'seal_segment', target_node_id: target.node_id, dry_run })
          }
        />

        <div className="space-y-2 border-t border-line pt-4">
          <svg
            viewBox="0 0 320 14"
            preserveAspectRatio="none"
            className="h-3 w-full"
            role="img"
            aria-label={t('opsView.placement.tiers')}
          >
            <rect x="0" y="0" width="320" height="14" className="fill-line" />
            <rect x="0" y="0" width={(hotPct / 100) * 320} height="14" className="fill-ink" />
            <rect
              x={(hotPct / 100) * 320}
              y="0"
              width={(coldPct / 100) * 320}
              height="14"
              className="fill-read"
            />
          </svg>
          <dl className="flex justify-between gap-4 *:last:text-right">
            {tiers.map(({ label, bytes, pct }) => (
              <div key={label}>
                <dt className="text-xs text-ink3">{label}</dt>
                <dd className="tabular-nums">
                  {byteText(bytes)} ({number(pct, 1)}%)
                </dd>
              </div>
            ))}
          </dl>
        </div>
      </CardContent>
    </Card>
  );
}
