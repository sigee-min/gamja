import { type TimeWindow, windowPercent } from '@/components/admin/telemetry/svgScale';
import { t } from '@/lib/i18n';
import type { ClusterSnapshot } from '@/lib/types';
import type { HealthIssue } from './clusterHealth';

/** Something that happened at a time the cluster reports. */
export interface TimeMark {
  at: number;
  label: string;
}

export function clusterMarks(snapshot: ClusterSnapshot, issues: readonly HealthIssue[]): TimeMark[] {
  return [
    ...issues.flatMap(({ sinceMs, subject, title }) =>
      sinceMs ? [{ at: sinceMs, label: `${subject}: ${title}` }] : [],
    ),
    ...snapshot.replica_groups.flatMap(({ group_id, last_promotion_ms, leader_node_id }) =>
      last_promotion_ms > 0
        ? [
            {
              at: last_promotion_ms,
              label: t('opsView.load.event_leader', {
                group: group_id,
                node: leader_node_id ?? t('opsView.none'),
              }),
            },
          ]
        : [],
    ),
    ...snapshot.agents.flatMap(({ node_id, uptime_secs, last_heartbeat_ms }) =>
      uptime_secs > 0
        ? [
            {
              at: (last_heartbeat_ms || snapshot.captured_at_ms) - uptime_secs * 1000,
              label: t('opsView.load.event_started', { node: node_id }),
            },
          ]
        : [],
    ),
  ];
}

/** Marks inside the window in order, lettered; marks closer than their letters share one. */
export function placeMarks(marks: readonly TimeMark[], window: TimeWindow) {
  const placed: Array<{ at: number; letter: string; left: number; labels: string[] }> = [];
  const inside = marks
    .filter(({ at }) => at >= window.start && at <= window.end)
    .sort((a, b) => a.at - b.at);
  for (const { at, label } of inside) {
    const left = windowPercent(at, window);
    const previous = placed.at(-1);
    if (previous && left - previous.left < 4) previous.labels.push(label);
    else placed.push({ at, left, letter: String.fromCharCode(65 + placed.length), labels: [label] });
  }
  return placed;
}
