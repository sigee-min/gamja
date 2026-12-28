import { StatusLabel } from '@/components/shared/StatusLabel';
import { latency, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, Tier2EvidenceDossier } from '@/lib/types';
import { Fact } from './Fact';

export interface DossierPanelProps {
  dossier: Tier2EvidenceDossier | null;
  locale: Locale;
}

/** The measurements and events the suggestion rests on. */
export function DossierPanel({ dossier, locale }: DossierPanelProps) {
  if (!dossier) {
    return <p className="text-ink3">{t('opsView.pilot.no_evidence', undefined, locale)}</p>;
  }

  const { cluster_summary: cluster, target_metrics: target, maintenance } = dossier;
  const conflict = maintenance.conflict_detected;
  return (
    <div className="space-y-4">
      <dl className="grid grid-cols-2 gap-x-4 gap-y-2">
        <Fact label={t('opsView.pilot.target', undefined, locale)} className="font-code">
          {target.target_id}
        </Fact>
        <Fact label={t('decision_ai.maintenance', undefined, locale)}>
          <StatusLabel
            state={conflict ? 'warning' : 'ok'}
            label={t(conflict ? 'decision_ai.maintenance_conflict' : 'decision_ai.maintenance_clear', undefined, locale)}
          />
          {maintenance.in_flight.length > 0 && (
            <div className="font-code text-xs">{maintenance.in_flight.join(', ')}</div>
          )}
          {maintenance.conflict_detail && <div>{maintenance.conflict_detail}</div>}
        </Fact>
        <Fact label={t('opsView.space', undefined, locale)}>{target.disk_pressure_pct}%</Fact>
        <Fact label={t('opsView.memory', undefined, locale)}>{target.mem_pressure_pct}%</Fact>
        <Fact label={t('overview.kpi.p99_latency', undefined, locale)}>{latency(target.p99_ms)} ms</Fact>
        <Fact label={t('decision_ai.tile_repl_lag', undefined, locale)}>{target.repl_lag}</Fact>
        <Fact label={t('opsView.pilot.healthy_stripes', undefined, locale)}>{target.scrub_pct}%</Fact>
        <Fact label={t('opsView.pilot.groups_below_quorum', undefined, locale)}>
          {target.features?.sub_quorum_groups ?? 0}
        </Fact>
        <Fact label={t('decision_ai.nodes', undefined, locale)}>
          {t(
            'decision_ai.nodes_health',
            {
              healthy: cluster.healthy_nodes,
              total: cluster.total_nodes,
              degraded: cluster.degraded_nodes,
            },
            locale,
          )}
        </Fact>
        <Fact label={t('decision_ai.term_rev_quorum', undefined, locale)}>
          {`T${cluster.term} / R${cluster.revision} / Q${cluster.quorum_size}`}
        </Fact>
      </dl>

      {dossier.preflight_results.length > 0 && (
        <div>
          <h4 className="text-xs text-ink3">{t('decision_ai.preflight', undefined, locale)}</h4>
          <ul className="list-inside list-disc wrap-anywhere">
            {dossier.preflight_results.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
        </div>
      )}

      {dossier.recent_events.length > 0 && (
        <div>
          <h4 className="text-xs text-ink3">{t('decision_ai.recent_events', undefined, locale)}</h4>
          <ul className="divide-y divide-line">
            {dossier.recent_events.map((event, idx) => (
              <li key={`${event.time_ms}-${idx}`} className="py-2 wrap-anywhere">
                {event.summary}
                <div className="text-xs text-ink3 tabular-nums">
                  {event.subject} · {utcTimestamp(event.time_ms)}
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}

      <dl className="space-y-2">
        {cluster.agents_summary && (
          <Fact label={t('decision_ai.cluster_summary', undefined, locale)} className="text-xs text-ink2">
            {cluster.agents_summary}
            <div>{cluster.groups_summary}</div>
          </Fact>
        )}
        <Fact label={t('decision_ai.evidence_hash', undefined, locale)} className="font-code text-xs text-ink2">
          {dossier.evidence_hash}
        </Fact>
      </dl>
    </div>
  );
}
