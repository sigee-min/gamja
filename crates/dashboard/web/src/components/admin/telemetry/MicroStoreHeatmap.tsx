import { Name } from '@/components/shared/Name';
import { t } from '@/lib/i18n';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { latency, number } from '@/lib/format';
import type { AgentCardView, DeviceInfo } from '@/lib/types';
import { cn } from '@/lib/utils';
import type { MicroStoreCell } from '../types';

const HEATMAP_SLOT_COUNT = 64;

type DeviceMatch = { device: DeviceInfo; nodeId: string };

export type HeatmapSlot = { slotIndex: number } & (
  | { kind: 'telemetry-only'; cell: MicroStoreCell }
  | ({ kind: 'device'; cell: MicroStoreCell } & DeviceMatch)
);

export function buildHeatmapSlots(
  microStores: MicroStoreCell[],
  agents: AgentCardView[],
): HeatmapSlot[] {
  const visibleCells = microStores.slice(0, HEATMAP_SLOT_COUNT);
  const visibleIds = new Set(visibleCells.map((cell) => cell.id));
  const matches = new Map<string, DeviceMatch | null>();

  // telemetry_bands.rs emits node-only IDs or `node_id:disk-device_id`.
  // Index only identities that will be shown; never pair independent snapshots by position.
  if (visibleIds.size > 0) {
    for (const agent of agents) {
      for (const device of agent.devices) {
        const id = `${agent.node_id}:disk-${device.id}`;
        if (visibleIds.has(id)) {
          // An ambiguous snapshot identity cannot safely identify a detail target.
          matches.set(id, matches.has(id) ? null : { device, nodeId: agent.node_id });
        }
      }
    }
  }

  return visibleCells.map((cell, slotIndex): HeatmapSlot => {
    const match = matches.get(cell.id);
    return match
      ? { slotIndex, kind: 'device', cell, ...match }
      : { slotIndex, kind: 'telemetry-only', cell };
  });
}

type Level = 'normal' | 'high' | 'very_high';

/** Each level has its own fill pattern, so it reads without color. */
const LEVEL_CLASS: Record<Level, string> = {
  normal: 'border-control bg-card text-ink',
  high: 'border-warn bg-warn-soft bg-[repeating-linear-gradient(135deg,var(--color-warn)_0_1px,transparent_1px_6px)] text-ink',
  very_high: 'border-bad bg-bad text-onaction',
};

function levelOf(cell: MicroStoreCell): Level {
  if (cell.pressure_pct >= 85) return 'very_high';
  return cell.pressure_pct >= 65 ? 'high' : 'normal';
}

/** Reported memory load, one square per device, with the same rows as a list below. */
export function MicroStoreHeatmap({
  slots,
  onSelectSlot,
}: {
  slots: HeatmapSlot[];
  onSelectSlot: (device: DeviceInfo, nodeId: string) => void;
}) {
  const open = (slot: HeatmapSlot) =>
    slot.kind === 'device' ? () => onSelectSlot(slot.device, slot.nodeId) : undefined;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-ink3">
        <span className="tabular-nums">{t('opsView.load.count', { n: slots.length })}</span>
        {(['normal', 'high', 'very_high'] as const).map((level) => (
          <span key={level} className="inline-flex items-center gap-2">
            <span aria-hidden className={cn('h-3 w-3 border', LEVEL_CLASS[level])} />
            {t(`opsView.load.${level}`)}
          </span>
        ))}
      </div>

      <ul
        aria-label={t('opsView.load.squares')}
        className="grid grid-cols-[repeat(auto-fill,minmax(3.25rem,1fr))] gap-2"
      >
        {slots.map((slot) => {
          const { cell } = slot;
          const percent = `${number(cell.pressure_pct)}%`;
          return (
            <li key={slot.slotIndex}>
              <Tooltip>
                <TooltipTrigger asChild>
                  <button
                    type="button"
                    onClick={open(slot)}
                    aria-disabled={slot.kind === 'telemetry-only' || undefined}
                    aria-label={t('opsView.load.square', {
                      id: cell.id,
                      pct: percent,
                      level: t(`opsView.load.${levelOf(cell)}`),
                    })}
                    className={cn(
                      'h-11 w-full rounded-md border font-semibold tabular-nums',
                      slot.kind === 'device' ? 'hover:border-ink' : 'cursor-default border-dashed',
                      LEVEL_CLASS[levelOf(cell)],
                    )}
                  >
                    <span className={levelOf(cell) === 'high' ? 'bg-warn-soft px-1' : undefined}>
                      {percent}
                    </span>
                  </button>
                </TooltipTrigger>
                <TooltipContent className="font-code">{cell.id}</TooltipContent>
              </Tooltip>
            </li>
          );
        })}
      </ul>

      <details>
        <summary className="w-fit cursor-pointer py-1 text-accent phone:py-3">
          {t('opsView.load.as_list')}
        </summary>
        <Table aria-label={t('opsView.load.title')}>
          <TableHeader>
            <TableRow>
              <TableHead>{t('opsView.load.device')}</TableHead>
              <TableHead>{t('opsView.load.memory')}</TableHead>
              <TableHead>{t('overview.kpi.p99_latency')}</TableHead>
              <TableHead>{t('decision_ai.maintenance')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {[...slots]
              .sort((a, b) => b.cell.pressure_pct - a.cell.pressure_pct)
              .map((slot) => (
                <TableRow key={slot.slotIndex}>
                  <TableCell>
                    {slot.kind === 'device' ? (
                      <button type="button" onClick={open(slot)} className="text-left hover:underline">
                        <Name>{slot.cell.id}</Name>
                      </button>
                    ) : (
                      <Name>{slot.cell.id}</Name>
                    )}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {number(slot.cell.pressure_pct, 1)}% · {t(`opsView.load.${levelOf(slot.cell)}`)}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {slot.cell.latency_ms > 0
                      ? `${latency(slot.cell.latency_ms)} ms`
                      : t('opsView.not_measured')}
                  </TableCell>
                  <TableCell className="font-code">
                    {slot.cell.in_flight_maintenance.join(', ') || t('opsView.none')}
                  </TableCell>
                </TableRow>
              ))}
          </TableBody>
        </Table>
      </details>
    </div>
  );
}
