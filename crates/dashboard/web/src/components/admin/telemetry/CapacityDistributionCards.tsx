import { t } from '@/lib/i18n';
import { byteText, number, percent } from '@/lib/format';
import type { CapacityWaterfall, WorkloadMix } from '../types';

export function CapacityWaterfallSvg({ waterfall }: { waterfall: CapacityWaterfall }) {
  const stages = [
    { label: t('telemetry.logical'), value: waterfall.logical, fillClass: 'fill-ink' },
    { label: 'FastCDC', value: waterfall.fastcdc, fillClass: 'fill-ink2' },
    { label: 'Zstd', value: waterfall.zstd, fillClass: 'fill-ink3' },
    { label: t('telemetry.physical'), value: waterfall.physical, fillClass: 'fill-read' },
  ];
  const baseMax = Math.max(1, ...stages.map((s) => s.value));
  const reduction =
    waterfall.logical > 0 && waterfall.physical > 0
      ? `${number(waterfall.logical / waterfall.physical, 2)}x`
      : '-';

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between text-sm">
        <span className="text-ink3">{t('telemetry.reduction_pipeline')}</span>
        <span className="font-semibold tabular-nums text-ink">
          {t('telemetry.net', { ratio: reduction })}
        </span>
      </div>
      <div className="space-y-2">
        {stages.map((stage) => {
          const widthPx = Math.max(4, (stage.value / baseMax) * 260);
          return (
            <div key={stage.label} className="grid grid-cols-[126px_1fr_78px] items-center gap-2 text-sm">
              <span className="truncate text-ink3">{stage.label}</span>
              <svg viewBox="0 0 260 12" className="h-3 w-full" aria-hidden="true">
                <rect x="0" y="1" width="260" height="10" rx="3" className="fill-sunk" />
                <rect x="0" y="1" width={widthPx} height="10" rx="3" className={stage.fillClass} />
              </svg>
              <span className="text-right tabular-nums text-ink">
                {byteText(stage.value)}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function DonutRingGauge({
  label,
  percentValue,
  centerText,
  detailText,
  strokeClass = 'stroke-ink',
}: {
  label: string;
  percentValue: number;
  centerText: string;
  detailText: string;
  strokeClass?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(percentValue) ? percentValue : 0));
  const r = 36;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - clamped / 100);

  return (
    <div className="flex flex-col items-center rounded-lg border border-line bg-bg px-3 py-3 text-center">
      <svg viewBox="0 0 96 96" className="h-24 w-24" role="img" aria-label={label}>
        <circle cx="48" cy="48" r={r} fill="none" className="stroke-line" strokeWidth="8" />
        <circle
          cx="48"
          cy="48"
          r={r}
          fill="none"
          className={strokeClass}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={offset}
          transform="rotate(-90 48 48)"
        />
        <text
          x="48"
          y="52"
          textAnchor="middle"
          className="fill-ink tabular-nums text-sm font-semibold"
        >
          {centerText}
        </text>
      </svg>
      <div className="mt-2 text-sm font-medium text-ink">{label}</div>
      <div className="text-xs tabular-nums text-ink3">{detailText}</div>
    </div>
  );
}

export function WorkloadMixBar({ mix }: { mix: WorkloadMix }) {
  const items = [
    { label: 'S3', value: mix.s3, fillClass: 'fill-ink' },
    { label: 'Table', value: mix.table, fillClass: 'fill-read' },
    { label: 'CSI', value: mix.csi, fillClass: 'fill-ink3' },
    { label: 'OCI / NFS', value: mix.oci_nfs, fillClass: 'fill-control' },
  ];
  const total = Math.max(1, items.reduce((acc, it) => acc + it.value, 0));

  let cursor = 0;
  const rects = items.map((it) => {
    const width = (it.value / total) * 320;
    const x = cursor;
    cursor += width;
    return { ...it, x, width };
  });

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between text-sm">
        <span className="font-medium text-ink">{t('telemetry.workload_mix')}</span>
        <span className="tabular-nums text-ink3">
          {t('telemetry.total_size', { size: byteText(mix.s3 + mix.table + mix.csi + mix.oci_nfs) })}
        </span>
      </div>
      <svg viewBox="0 0 320 14" className="h-3.5 w-full rounded-md" role="img" aria-label={t('telemetry.workload_mix_bar')}>
        <rect x="0" y="0" width="320" height="14" rx="4" className="fill-sunk" />
        {rects.map((r) => (
          <rect key={r.label} x={r.x} y="0" width={Math.max(0, r.width)} height="14" className={r.fillClass} />
        ))}
      </svg>
      <div className="grid grid-cols-2 gap-2 text-sm xl:grid-cols-4">
        {items.map((it) => {
          const pct = percent(it.value, total);
          return (
            <div key={it.label} className="flex items-center justify-between rounded-md border border-line bg-bg px-3 py-2">
              <span className="inline-flex items-center gap-2 text-ink3">
                <svg viewBox="0 0 8 8" className="h-2 w-2" aria-hidden="true">
                  <rect x="0" y="0" width="8" height="8" rx="2" className={it.fillClass} />
                </svg>
                {it.label}
              </span>
              <span className="tabular-nums font-medium text-ink">
                {number(pct, 0)}%
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
