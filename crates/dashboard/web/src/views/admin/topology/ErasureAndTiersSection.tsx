import { StatusLabel } from '@/components/admin/StatusLabel';
import { SkeletonLines } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { byteText, number, percent } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AgentCardView, ConsoleAdminOp, ErasureStatus, PreflightReport } from '@/lib/types';

export interface ErasureAndTiersSectionProps {
  agents: AgentCardView[];
  resolvedErasure: ErasureStatus | undefined;
  /** Without a report: it failed, rather than being on its way. */
  erasureFailed?: boolean;
  canOperate: boolean;
  preflight: PreflightReport | null;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function ErasureAndTiersSection(props: ErasureAndTiersSectionProps) {
  return (
    <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-2">
      <ProtectionCard
        erasure={props.resolvedErasure}
        failed={props.erasureFailed}
        preflight={props.preflight}
      />
      <RepairCard {...props} />
    </div>
  );
}

/** What the cluster survives, and whether it is ready for maintenance. */
function ProtectionCard({
  erasure,
  failed,
  preflight,
}: {
  erasure: ErasureStatus | undefined;
  failed?: boolean;
  preflight: PreflightReport | null;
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
        ) : failed ? (
          <p className="text-ink3">{t('opsView.not_reported')}</p>
        ) : (
          <SkeletonLines />
        )}
        {hint && <p className="text-ink2">{hint}</p>}
      </CardContent>
    </Card>
  );
}

/** Copies that need repair, and where the bytes lie. */
function RepairCard({ agents, canOperate, onTriggerAdminOp }: ErasureAndTiersSectionProps) {
  const target = agents[0]?.node_id;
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
        <div className="flex flex-wrap items-center gap-2">
          <Button
            disabled={!canOperate || !target}
            onClick={() =>
              target && onTriggerAdminOp({ action: 'repl_reconcile', target_node_id: target })
            }
          >
            {t('opsView.placement.scrub')}
          </Button>
          <Button
            disabled={!canOperate || !target}
            onClick={() =>
              target &&
              onTriggerAdminOp({ action: 'gc_trigger', target_node_id: target, dry_run: false })
            }
          >
            {t('opsView.placement.gc')}
          </Button>
          <p className="basis-full text-xs text-ink3">
            {target && t('opsView.placement.runs_on', { node: target })}{' '}
            {!canOperate && t('opsView.placement.blocked')}
          </p>
        </div>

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
