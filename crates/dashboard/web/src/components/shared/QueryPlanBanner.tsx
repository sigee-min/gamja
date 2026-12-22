import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { QueryPlanInfo } from '@/lib/types';

export interface QueryPlanBannerProps {
  plan: QueryPlanInfo;
}

export function QueryPlanBanner({ plan }: QueryPlanBannerProps) {
  const bps = Number(plan.selectivity_bps);
  const selPct = Number.isFinite(bps) ? `${(bps / 100).toFixed(2)}% (${number(bps)} bps)` : '-';
  return (
    <div className="grid grid-cols-1 gap-2 rounded-lg border border-line bg-bg p-3 text-sm sm:grid-cols-3">
      <div>
        <div className="text-ink3">{t('query_plan.execution_plan')}</div>
        <div className="mt-0.5 font-code font-semibold text-ink">
          {plan.execution_path}
        </div>
      </div>
      <div>
        <div className="text-ink3">{t('query_plan.estimated_candidates')}</div>
        <div className="mt-0.5 font-semibold tabular-nums text-ink">
          {number(plan.estimated_candidates)}
        </div>
      </div>
      <div>
        <div className="text-ink3">{t('query_plan.selectivity')}</div>
        <div className="mt-0.5 font-semibold tabular-nums text-ink">
          {selPct}
        </div>
      </div>
    </div>
  );
}
