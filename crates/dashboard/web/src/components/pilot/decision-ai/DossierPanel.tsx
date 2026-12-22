import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, Tier2EvidenceDossier } from '@/lib/types';
import { cn } from '@/lib/utils';
import { EvidenceHashBox } from './EvidenceHashBox';

export interface DossierPanelProps {
  dossier: Tier2EvidenceDossier | null;
  locale: Locale;
}

export function DossierPanel({ dossier, locale }: DossierPanelProps) {
  if (!dossier) {
    return (
      <div className="rounded-lg border border-line bg-bg p-3 text-sm text-ink3">
        {t('decision_ai.no_dossier', undefined, locale)}
      </div>
    );
  }

  const cs = dossier.cluster_summary;
  const tm = dossier.target_metrics;
  const targetMetricTiles = [
    { id: 'disk', label: t('decision_ai.tile_disk', undefined, locale), value: `${tm.disk_pressure_pct}%` },
    { id: 'mem', label: t('decision_ai.tile_mem', undefined, locale), value: `${tm.mem_pressure_pct}%` },
    { id: 'p99', label: 'p99', value: `${tm.p99_ms} ms` },
    { id: 'repl_lag', label: t('decision_ai.tile_repl_lag', undefined, locale), value: String(tm.repl_lag) },
    { id: 'scrub', label: t('decision_ai.tile_scrub', undefined, locale), value: `${tm.scrub_pct}%` },
    { id: 'sub_quorum', label: t('decision_ai.tile_sub_quorum', undefined, locale), value: String(tm.features?.sub_quorum_groups ?? 0) },
  ];

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-line bg-card p-3 text-sm">
        <div className="mb-2 font-semibold text-ink">
          {t('decision_ai.cluster_summary', undefined, locale)}
        </div>
        <dl className="grid grid-cols-2 gap-x-3 gap-y-2">
          <div>
            <dt className="text-xs text-ink3">{t('decision_ai.cluster', undefined, locale)}</dt>
            <dd className="font-code text-ink">{cs.cluster_id || '-'}</dd>
          </div>
          <div>
            <dt className="text-xs text-ink3">{t('decision_ai.term_rev_quorum', undefined, locale)}</dt>
            <dd className="text-ink tabular-nums">
              {`T${cs.term} / R${cs.revision} / Q${cs.quorum_size}`}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink3">{t('decision_ai.nodes', undefined, locale)}</dt>
            <dd className="text-ink tabular-nums">
              {t(
                'decision_ai.nodes_health',
                { healthy: cs.healthy_nodes, total: cs.total_nodes, degraded: cs.degraded_nodes },
                locale,
              )}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink3">{t('decision_ai.groups', undefined, locale)}</dt>
            <dd className="text-ink">{cs.groups_summary || '-'}</dd>
          </div>
        </dl>
        {cs.agents_summary && (
          <div className="mt-2 border-t border-line pt-2 text-xs text-ink3">
            {cs.agents_summary}
          </div>
        )}
      </div>

      <div className="rounded-lg border border-line bg-card p-3 text-sm">
        <div className="mb-2 flex items-center justify-between gap-2">
          <span className="font-semibold text-ink">
            {t('decision_ai.target_metrics', undefined, locale)}
          </span>
          <span className="font-code text-xs text-ink3">{tm.target_id}</span>
        </div>
        <div className="grid grid-cols-3 gap-2 font-code text-xs tabular-nums">
          {targetMetricTiles.map((tile) => (
            <div key={tile.id} className="rounded-md border border-line bg-bg px-2 py-1">
              <div className="text-xs text-ink3">{tile.label}</div>
              <div className="font-semibold text-ink">{tile.value}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-lg border border-line bg-card p-3 text-sm">
        <div className="mb-2 flex items-center justify-between gap-2">
          <span className="font-semibold text-ink">
            {t('decision_ai.maintenance', undefined, locale)}
          </span>
          <span
            className={cn(
              'inline-flex items-center gap-1 text-xs font-medium',
              dossier.maintenance.conflict_detected ? 'text-warn' : 'text-ok',
            )}
          >
            {dossier.maintenance.conflict_detected ? (
              <AlertTriangle className="h-3 w-3" />
            ) : (
              <CheckCircle2 className="h-3 w-3" />
            )}
            <span>
              {dossier.maintenance.conflict_detected
                ? t('decision_ai.maintenance_conflict', undefined, locale)
                : t('decision_ai.maintenance_clear', undefined, locale)}
            </span>
          </span>
        </div>
        {dossier.maintenance.in_flight.length > 0 && (
          <p className="pt-1 font-code text-xs text-ink2">
            {dossier.maintenance.in_flight.join(', ')}
          </p>
        )}
        {dossier.maintenance.conflict_detail && (
          <p className="mt-2 text-xs text-warn">{dossier.maintenance.conflict_detail}</p>
        )}
      </div>

      <div className="rounded-lg border border-line bg-card p-3 text-sm space-y-2">
        <div>
          <div className="text-xs font-semibold text-ink">
            {t('decision_ai.blast_radius', undefined, locale)}
          </div>
          <p className="mt-0.5 text-ink2">{dossier.blast_radius}</p>
        </div>
        <div>
          <div className="text-xs font-semibold text-ink">
            {t('decision_ai.rollback_plan', undefined, locale)}
          </div>
          <p className="mt-0.5 text-ink2">{dossier.rollback_plan}</p>
        </div>
        {dossier.preflight_results.length > 0 && (
          <div>
            <div className="text-xs font-semibold text-ink">
              {t('decision_ai.preflight', undefined, locale)}
            </div>
            <ul className="mt-1 space-y-1 font-code text-xs text-ink2">
              {dossier.preflight_results.map((item, idx) => (
                <li
                  key={`${idx}-${item.slice(0, 24)}`}
                  className="rounded-md border border-line bg-bg px-2 py-1 break-all"
                >
                  {item}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {dossier.recent_events.length > 0 && (
        <div className="rounded-lg border border-line bg-card p-3 text-sm">
          <div className="mb-2 font-semibold text-ink">
            {t('decision_ai.recent_events', undefined, locale)}
          </div>
          <ul className="space-y-2">
            {dossier.recent_events.map((ev, idx) => (
              <li
                key={`${ev.time_ms}-${idx}`}
                className="rounded-md border border-line bg-bg px-3 py-2"
              >
                <div className="flex items-center justify-between gap-2 font-code text-xs text-ink3">
                  <span>{`${ev.event_type} (${ev.subject})`}</span>
                  <span>{utcTimestamp(ev.time_ms)}</span>
                </div>
                <div className="mt-0.5 text-xs text-ink">{ev.summary}</div>
              </li>
            ))}
          </ul>
        </div>
      )}

      <EvidenceHashBox hash={dossier.evidence_hash} locale={locale} />
    </div>
  );
}
