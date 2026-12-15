import { t } from '@/lib/i18n';
import { compact, number, percent } from '@/lib/format';
import { cn } from '@/lib/utils';
import type { QosPipeStats } from '../types';

export function QosStackedPipe({ qos }: { qos: QosPipeStats }) {
  const total = qos.p0 + qos.p1 + qos.p2;
  const pipeWidth = 320;

  const lanes = [
    { label: t('telemetry.p0_control'), value: qos.p0, pct: percent(qos.p0, total), dotClass: 'bg-ink' },
    { label: t('telemetry.p1_data'), value: qos.p1, pct: percent(qos.p1, total), dotClass: 'bg-series-3' },
    { label: t('telemetry.p2_bulk'), value: qos.p2, pct: percent(qos.p2, total), dotClass: 'bg-series-5' },
  ];
  const [p0W, p1W, p2W] = lanes.map((lane) => (lane.pct / 100) * pipeWidth);

  return (
    <div className="space-y-3">
      <svg viewBox={`0 0 ${pipeWidth} 22`} className="h-5.5 w-full rounded-md" role="img" aria-label={t('telemetry.qos_pipe')}>
        <rect x="0" y="2" width={pipeWidth} height="18" rx="4" className="fill-soft" />
        <rect x="0" y="2" width={p0W} height="18" rx="4" className="fill-ink" />
        <rect x={p0W} y="2" width={p1W} height="18" className="fill-series-3" />
        <rect x={p0W + p1W} y="2" width={p2W} height="18" rx="3" className="fill-series-5" />
      </svg>

      <div className="grid grid-cols-3 gap-2 text-xs">
        {lanes.map((lane) => (
          <div key={lane.label} className="rounded-lg border border-line-soft bg-canvas px-2.5 py-2">
            <div className="flex items-center gap-1.5 text-2xs text-muted">
              <span className={cn('h-2 w-2 rounded-xs', lane.dotClass)} />
              <span>{lane.label}</span>
            </div>
            <div className="mt-1 text-sm font-semibold tabular-nums text-ink">
              {compact(lane.value)} <span className="text-2xs font-normal text-muted">({number(lane.pct, 0)}%)</span>
            </div>
          </div>
        ))}
      </div>

      <div className="flex items-center justify-between border-t border-line-soft pt-2.5 text-xs">
        <span className="text-muted">{t('telemetry.credit_stalls')}</span>
        <span
          className={cn(
            'font-semibold tabular-nums',
            qos.credit_stalls > 0 ? 'text-warn-ink' : 'text-ink',
          )}
        >
          {number(qos.credit_stalls)}
        </span>
      </div>
    </div>
  );
}
