import { t } from '@/lib/i18n';
import { compact, number, percent } from '@/lib/format';
import { cn } from '@/lib/utils';
import type { QosPipeStats } from '../types';

export function QosStackedPipe({ qos }: { qos: QosPipeStats }) {
  const total = qos.p0 + qos.p1 + qos.p2;
  const pipeWidth = 320;

  const lanes = [
    { label: t('telemetry.p0_control'), value: qos.p0, pct: percent(qos.p0, total), dotClass: 'bg-ink' },
    { label: t('telemetry.p1_data'), value: qos.p1, pct: percent(qos.p1, total), dotClass: 'bg-ink3' },
    { label: t('telemetry.p2_bulk'), value: qos.p2, pct: percent(qos.p2, total), dotClass: 'bg-control' },
  ];
  const [p0W, p1W, p2W] = lanes.map((lane) => (lane.pct / 100) * pipeWidth);

  return (
    <div className="space-y-3">
      <svg viewBox={`0 0 ${pipeWidth} 22`} className="h-5.5 w-full rounded-md" role="img" aria-label={t('telemetry.qos_pipe')}>
        <rect x="0" y="2" width={pipeWidth} height="18" rx="4" className="fill-sunk" />
        <rect x="0" y="2" width={p0W} height="18" rx="4" className="fill-ink" />
        <rect x={p0W} y="2" width={p1W} height="18" className="fill-ink3" />
        <rect x={p0W + p1W} y="2" width={p2W} height="18" rx="3" className="fill-control" />
      </svg>

      <div className="grid grid-cols-3 gap-2 text-sm">
        {lanes.map((lane) => (
          <div key={lane.label} className="rounded-lg border border-line bg-bg px-3 py-2">
            <div className="flex items-center gap-2 text-xs text-ink3">
              <span className={cn('h-2 w-2', lane.dotClass)} />
              <span>{lane.label}</span>
            </div>
            <div className="mt-1 text-sm font-semibold tabular-nums text-ink">
              {compact(lane.value)} <span className="text-xs font-normal text-ink3">({number(lane.pct, 0)}%)</span>
            </div>
          </div>
        ))}
      </div>

      <div className="flex items-center justify-between border-t border-line pt-3 text-sm">
        <span className="text-ink3">{t('telemetry.credit_stalls')}</span>
        <span
          className={cn(
            'font-semibold tabular-nums',
            qos.credit_stalls > 0 ? 'text-warn' : 'text-ink',
          )}
        >
          {number(qos.credit_stalls)}
        </span>
      </div>
    </div>
  );
}
