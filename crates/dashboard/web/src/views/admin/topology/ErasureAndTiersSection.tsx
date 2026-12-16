import { t } from '@/lib/i18n';
import { Recycle, RefreshCw, ShieldCheck } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { byteText, number, percent } from '@/lib/format';
import type { AgentCardView, ConsoleAdminOp, ErasureStatus, PreflightReport } from '@/lib/types';

export interface ErasureAndTiersSectionProps {
  agents: AgentCardView[];
  resolvedErasure: ErasureStatus | undefined;
  canOperate: boolean;
  preflight: PreflightReport | null;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function ErasureAndTiersSection({
  agents,
  resolvedErasure,
  canOperate,
  preflight,
  onTriggerAdminOp,
}: ErasureAndTiersSectionProps) {
  const primaryNodeId = agents[0]?.node_id;
  const hint = resolvedErasure?.resolution.upgrade_blocked_reason ||
    resolvedErasure?.resolution.next_upgrade_hint;

  const hotTotalBytes = agents.reduce(
    (acc, a) => acc + (a.replication?.local_shard_bytes ?? 0),
    0,
  );
  const totalCommittedBytes = agents.reduce((acc, a) => acc + a.disk.committed_bytes, 0);
  const coldTotalBytes = Math.max(0, totalCommittedBytes - hotTotalBytes);
  const hasCommittedCapacity = totalCommittedBytes > 0;
  const hotPct = hasCommittedCapacity ? percent(hotTotalBytes, totalCommittedBytes) : 0;
  const coldPct = hasCommittedCapacity ? Math.max(0, 100 - hotPct) : 0;

  const totalStripesHealthy = agents.reduce(
    (acc, a) => acc + (a.replication?.last_reconcile?.stripes_healthy ?? 0),
    0,
  );
  const totalStripesDegraded = agents.reduce(
    (acc, a) => acc + (a.replication?.last_reconcile?.stripes_degraded ?? 0),
    0,
  );
  const totalStripesRepaired = agents.reduce(
    (acc, a) => acc + (a.replication?.last_reconcile?.stripes_repaired ?? 0),
    0,
  );

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>{t('topology.col_erasure_scheme')}</CardTitle>
          {resolvedErasure && (
            <StatusLabel state={resolvedErasure.policy === 'auto' ? 'auto' : 'manual'} />
          )}
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          {resolvedErasure && (
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-lg border border-line-soft bg-canvas p-3">
                <div className="text-muted">{t('topology.parity_layout')}</div>
                <div className="mt-1 font-code text-sm font-semibold text-ink">
                  {resolvedErasure.parity_layout}
                </div>
              </div>
              <div className="rounded-lg border border-line-soft bg-canvas p-3">
                <div className="text-muted">{t('topology.fault_tolerance')}</div>
                <div className="mt-1 text-sm font-semibold tabular-nums text-ink">
                  {t('topology.fault_tolerance_value', {
                    nodes: number(resolvedErasure.node_tolerance),
                    replicas: number(resolvedErasure.resolution.tier1_replicas),
                  })}
                </div>
              </div>
            </div>
          )}
          {hint && (
            <div className="rounded-lg border border-line bg-surface px-3 py-2 text-muted">
              {hint}
            </div>
          )}
          {preflight && (
            <div className="flex items-center justify-between border-t border-line-soft pt-2.5">
              <span className="text-muted">{t('topology.zero_knob_preflight')}</span>
              <StatusLabel state={preflight.ready ? 'ready' : 'warn'} />
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('topology.tiers_title')}</CardTitle>
          <Button
            size="sm"
            variant="secondary"
            disabled={!canOperate || !primaryNodeId}
            onClick={() =>
              primaryNodeId &&
              onTriggerAdminOp({
                action: 'repl_reconcile',
                target_node_id: primaryNodeId,
              })
            }
            icon={RefreshCw}
          >
            {t('topology.trigger_scrub')}
          </Button>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          <svg
            viewBox="0 0 320 14"
            className="h-3.5 w-full rounded"
            role="img"
            aria-label={t('topology.tier_split')}
          >
            <rect x="0" y="0" width="320" height="14" rx="4" className="fill-soft" />
            <rect x="0" y="0" width={(hotPct / 100) * 320} height="14" className="fill-ink" />
            <rect
              x={(hotPct / 100) * 320}
              y="0"
              width={(coldPct / 100) * 320}
              height="14"
              className="fill-accent"
            />
          </svg>
          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border border-line-soft bg-canvas p-3">
              <div className="text-muted">{t('topology.hot_tier')}</div>
              <div className="mt-1 text-sm font-semibold tabular-nums text-ink">
                {byteText(hotTotalBytes)} ({number(hotPct, 1)}%)
              </div>
            </div>
            <div className="rounded-lg border border-line-soft bg-canvas p-3">
              <div className="text-muted">{t('topology.cold_tier')}</div>
              <div className="mt-1 text-sm font-semibold tabular-nums text-ink">
                {byteText(coldTotalBytes)} ({number(coldPct, 1)}%)
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line-soft pt-2.5 tabular-nums">
            <span className="inline-flex items-center gap-1.5 text-ink">
              <ShieldCheck className="h-3.5 w-3.5 text-accent" />
              {t('topology.stripe_summary', {
                healthy: number(totalStripesHealthy),
                repaired: number(totalStripesRepaired),
                degraded: number(totalStripesDegraded),
              })}
            </span>
            <Button
              size="sm"
              variant="outline"
              disabled={!canOperate || !primaryNodeId}
              onClick={() =>
                primaryNodeId &&
                onTriggerAdminOp({
                  action: 'gc_trigger',
                  target_node_id: primaryNodeId,
                  dry_run: false,
                })
              }
             icon={Recycle}>
              {t('cluster.gc')}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
