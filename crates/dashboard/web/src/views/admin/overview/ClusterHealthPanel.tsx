import * as React from 'react';
import { StatusLabel } from '@/components/shared/StatusLabel';
import type { AdminPage } from '@/components/layout/consoleNav';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { ageText } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { GrowingList } from '@/components/ui/motion';
import { timeLabel } from '@/lib/format';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import type { ClusterHealth, HealthIssue } from './clusterHealth';

const MAX_VISIBLE = 5;

export interface ClusterHealthPanelProps {
  health: ClusterHealth;
  capturedAtMs: number;
  onOpenDetail: (target: DetailTarget) => void;
  onNavigate: (page: AdminPage) => void;
}

/** Issues of one subject, the worst first. */
function bySubject(issues: HealthIssue[]): HealthIssue[][] {
  const groups = new Map<string, HealthIssue[]>();
  for (const issue of issues) {
    const group = groups.get(issue.subject);
    if (group) group.push(issue);
    else groups.set(issue.subject, [issue]);
  }
  return [...groups.values()];
}

/** First thing on Status: what is wrong, how bad it is and where to act on it. */
export function ClusterHealthPanel({
  health: { counts, issues },
  capturedAtMs,
  onOpenDetail,
  onNavigate,
}: ClusterHealthPanelProps) {
  /** The height of the short list with its button, once that was pressed. */
  const [shortHeight, setShortHeight] = React.useState<number>();
  const expanded = shortHeight !== undefined;
  const listRef = React.useRef<HTMLUListElement>(null);
  // The button disappears, so focus goes to the first row it revealed.
  React.useEffect(() => {
    if (expanded) listRef.current?.children[MAX_VISIBLE]?.querySelector('button')?.focus();
  }, [expanded]);
  const plannedId = React.useId();
  const urgent = issues.filter((issue) => issue.severity !== 'info');
  const planned = issues.filter((issue) => issue.severity === 'info');
  const rows = bySubject(urgent);
  const hidden = rows.length - MAX_VISIBLE;

  const open = ({ target }: HealthIssue) =>
    target.kind === 'node'
      ? onOpenDetail({ kind: 'node', agent: target.agent })
      : onNavigate(target.page);

  return (
    <Card role="region" aria-label={t('overview.cluster_health')}>
      <CardHeader className="last:border-b-0">
        <CardTitle>
          {urgent.length === 0
            ? t(counts.nodesTotal > 0 ? 'opsView.health.healthy' : 'opsView.health.no_nodes')
            : t(urgent.length === 1 ? 'overview.health.issues_one' : 'overview.health.issues_many', {
                n: urgent.length,
              })}
        </CardTitle>
        <span className="text-ink3 tabular-nums">
          {t('opsView.health.nodes', { active: counts.nodesActive, total: counts.nodesTotal })}
          {counts.controllersTotal > 0 && (
            <>
              {' · '}
              {t('opsView.health.controllers', {
                reachable: counts.controllersReachable,
                total: counts.controllersTotal,
              })}
              {' · '}
              {t(counts.hasLeader ? 'opsView.health.leader' : 'opsView.issue.no_leader')}
            </>
          )}
        </span>
      </CardHeader>

      {counts.nodesTotal === 0 && (
        <CardContent className="flex flex-wrap items-center justify-between gap-3">
          <p>{t('opsView.health.no_nodes_hint')}</p>
          <Button onClick={() => onNavigate('topology')}>{t('opsView.health.open_nodes')}</Button>
        </CardContent>
      )}
      {rows.length > 0 && (
        <GrowingList
          key={String(expanded)}
          ref={listRef}
          from={shortHeight}
          className="divide-y divide-line"
          aria-label={t('overview.health.issues_label')}
        >
          {(expanded ? rows : rows.slice(0, MAX_VISIBLE)).map((group) => (
            <IssueRow
              key={group[0]!.id}
              group={group}
              capturedAtMs={capturedAtMs}
              onOpen={() => open(group[0]!)}
            />
          ))}
        </GrowingList>
      )}
      {hidden > 0 && !expanded && (
        <div className="border-t border-line px-4 py-2">
          <Button
            variant="ghost"
            size="sm"
            className="-ml-3"
            onClick={(event) =>
              setShortHeight(
                listRef.current!.offsetHeight + event.currentTarget.parentElement!.offsetHeight,
              )
            }
          >
            {t('opsView.health.show_more', { n: hidden })}
          </Button>
        </div>
      )}
      {planned.length > 0 && (
        <CardContent
          className={cn(
            'grid gap-x-4 py-3 sm:grid-cols-[6rem_1fr]',
            // Right below the header, its line is the separator.
            (rows.length > 0 || counts.nodesTotal === 0) && 'border-t border-line',
          )}
        >
          <p id={plannedId} className="text-ink3">{t('opsView.health.planned')}</p>
          <ul aria-labelledby={plannedId} className="min-w-0 space-y-2">
            {planned.map((issue) => (
              <li key={issue.id}>
                <button
                  type="button"
                  onClick={() => open(issue)}
                  className="min-h-6 text-left font-code wrap-anywhere hover:underline phone:pt-6"
                >
                  {issue.subject}
                </button>
                <p className="max-w-prose text-ink2">
                  <span className="font-medium text-ink">{issue.title}.</span> {issue.detail}
                </p>
              </li>
            ))}
          </ul>
        </CardContent>
      )}
    </Card>
  );
}

function IssueRow({
  group,
  capturedAtMs,
  onOpen,
}: {
  group: HealthIssue[];
  capturedAtMs: number;
  onOpen: () => void;
}) {
  const [worst] = group;
  if (!worst) return null;
  const since = Math.min(...group.map((issue) => issue.sinceMs ?? Infinity));
  const destination =
    worst.target.kind === 'node'
      ? 'opsView.health.open_node'
      : worst.target.page === 'topology/tiers'
        ? 'opsView.health.open_placement'
        : 'opsView.health.open_nodes';
  return (
    <li className="grid gap-x-4 gap-y-2 px-4 py-3 sm:grid-cols-[6rem_1fr_auto]">
      <StatusLabel state={worst.severity} className="self-start" />
      <div className="min-w-0 wrap-anywhere">
        <span className="font-semibold">{worst.subject}</span>
        {Number.isFinite(since) && (
          <span className="ml-3 text-ink3 tabular-nums">
            {t('opsView.health.since', { time: timeLabel(since), age: ageText(since, capturedAtMs) })}
          </span>
        )}
        {group.map((issue) => (
          <p key={issue.id} className="text-ink2">
            <span className="font-medium text-ink">{issue.title}.</span> {issue.detail}
          </p>
        ))}
      </div>
      <Button
        className="self-start justify-self-start"
        aria-label={`${t(destination)}: ${worst.subject}`}
        onClick={onOpen}
      >
        {t(destination)}
      </Button>
    </li>
  );
}
