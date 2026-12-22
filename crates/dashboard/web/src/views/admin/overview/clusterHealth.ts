import type { AdminPage } from '@/components/layout/consoleNav';
import { ageText } from '@/components/shared/state';
import { byteText, number, percent } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AgentCardView, ClusterSnapshot } from '@/lib/types';

export type HealthSeverity = 'critical' | 'warning' | 'info';
export type HealthLevel = 'healthy' | 'warning' | 'critical';

/** Where an operator goes to act on an issue. */
export type HealthIssueTarget =
  | { kind: 'node'; agent: AgentCardView }
  | { kind: 'page'; page: AdminPage };

export interface HealthIssue {
  id: string;
  severity: HealthSeverity;
  /** What is affected, e.g. "Replica group grp-1". Issues with one subject belong together. */
  subject: string;
  /** What is wrong with it, short enough for a label. */
  title: string;
  detail: string;
  /** When it started, only where the cluster reports that time. */
  sinceMs?: number;
  target: HealthIssueTarget;
}

export interface ClusterHealth {
  level: HealthLevel;
  counts: {
    nodesActive: number;
    nodesTotal: number;
    controllersReachable: number;
    controllersTotal: number;
    quorumSize: number;
    hasLeader: boolean;
  };
  /** Sorted critical → warning → info, then by subject. */
  issues: HealthIssue[];
}

/** A node whose last heartbeat trails the snapshot by more than this is flagged. */
export const STALE_HEARTBEAT_MS = 30_000;

/** The store itself treats a disk as under high pressure from here on. */
export const NEARLY_FULL_PCT = 90;

const SEVERITY_RANK: Record<HealthSeverity, number> = { critical: 0, warning: 1, info: 2 };

function controllerIssues({ controllers, quorum_size: quorum }: ClusterSnapshot): HealthIssue[] {
  if (controllers.length === 0) return [];
  const issues: HealthIssue[] = [];
  const reachable = controllers.filter((c) => c.reachable).length;
  const subject = t('opsView.controllers');
  const target = { kind: 'page', page: 'topology' } as const;

  if (reachable < quorum) {
    issues.push({
      id: 'controllers:quorum',
      severity: 'critical',
      subject,
      title: t('opsView.issue.quorum_lost'),
      detail: t('opsView.issue.quorum_lost_detail', { reachable, total: controllers.length, quorum }),
      target,
    });
  } else {
    for (const peer of controllers.filter((c) => !c.reachable)) {
      issues.push({
        id: `controller:${peer.node_id}`,
        severity: 'warning',
        subject: t('opsView.issue.controller', { node: peer.node_id }),
        title: t('opsView.issue.unreachable'),
        detail: t('opsView.issue.unreachable_detail', { addr: peer.addr }),
        target,
      });
    }
  }
  if (!controllers.some((c) => c.is_leader && c.reachable)) {
    issues.push({
      id: 'controllers:leader',
      severity: 'critical',
      subject,
      title: t('opsView.issue.no_leader'),
      detail: t('opsView.issue.no_leader_detail'),
      target,
    });
  }
  return issues;
}

const STATE_SEVERITY: Partial<Record<AgentCardView['node_state'], HealthSeverity>> = {
  fenced: 'critical',
  degraded: 'warning',
  cordoned: 'info',
  draining: 'info',
  maintenance: 'info',
};

/** Everything wrong with one node, as of `atMs`. */
export function nodeIssues(agent: AgentCardView, atMs: number): HealthIssue[] {
  const issues: HealthIssue[] = [];
  const add = (
    kind: string,
    severity: HealthSeverity,
    title: string,
    detail: string,
    sinceMs?: number,
  ) =>
    issues.push({
      id: `node:${agent.node_id}:${kind}`,
      severity,
      subject: agent.node_id,
      title,
      detail,
      sinceMs,
      target: { kind: 'node', agent },
    });

  const stateSeverity = STATE_SEVERITY[agent.node_state];
  if (stateSeverity) {
    add(
      'state',
      stateSeverity,
      t(`opsView.issue.state.${agent.node_state}`),
      t(`opsView.issue.state.${agent.node_state}_detail`),
    );
  }
  const heartbeat = agent.last_heartbeat_ms;
  if (heartbeat > 0 && atMs - heartbeat > STALE_HEARTBEAT_MS) {
    add(
      'heartbeat',
      'warning',
      t('opsView.issue.silent'),
      t('opsView.issue.silent_detail', { age: ageText(heartbeat, atMs) }),
      heartbeat,
    );
  }
  const { committed_bytes: used, capacity_bytes: capacity } = agent.disk;
  const usedPct = percent(used, capacity);
  if (usedPct >= NEARLY_FULL_PCT) {
    add(
      'space',
      'warning',
      t('opsView.issue.nearly_full'),
      t('opsView.issue.nearly_full_detail', {
        pct: number(usedPct),
        total: byteText(capacity),
        free: byteText(Math.max(0, capacity - used)),
      }),
    );
  }

  const repl = agent.replication;
  if (repl?.fenced) {
    add(
      'replica-fenced',
      'critical',
      t('opsView.issue.replica_fenced'),
      repl.group
        ? t('opsView.issue.replica_fenced_group_detail', { term: repl.term, group: repl.group })
        : t('opsView.issue.replica_fenced_detail', { term: repl.term }),
    );
  }
  const reconcile = repl?.last_reconcile;
  if (reconcile?.stripes_unrecoverable) {
    add(
      'unrecoverable',
      'critical',
      t('opsView.issue.unrecoverable'),
      t('opsView.issue.unrecoverable_detail', { n: number(reconcile.stripes_unrecoverable) }),
    );
  }
  if (reconcile && reconcile.stripes_degraded > 0) {
    add(
      'degraded-stripes',
      'warning',
      t('opsView.issue.degraded_stripes'),
      t('opsView.issue.degraded_stripes_detail', { n: number(reconcile.stripes_degraded) }),
    );
  }
  const brake = reconcile?.brake_triggered;
  if (brake) {
    add('brake', 'warning', t('opsView.issue.repair_limited'), typeof brake === 'string' ? brake : brake.reason);
  }
  return issues;
}

function replicaGroupIssues(snapshot: ClusterSnapshot): HealthIssue[] {
  return snapshot.replica_groups
    .filter((g) => g.sub_quorum_fail_closed)
    .map((g) => ({
      id: `group:${g.group_id}:sub-quorum`,
      severity: 'critical' as const,
      subject: t('opsView.issue.group', { group: g.group_id }),
      title: t('opsView.issue.below_quorum'),
      detail: t('opsView.issue.below_quorum_detail'),
      target: { kind: 'page', page: 'topology/tiers' } as const,
    }));
}

/** Pure health summary derived from the cluster snapshot; no backend health API involved. */
export function computeClusterHealth(snapshot: ClusterSnapshot): ClusterHealth {
  const issues = [
    ...controllerIssues(snapshot),
    ...replicaGroupIssues(snapshot),
    ...snapshot.agents.flatMap((agent) => nodeIssues(agent, snapshot.captured_at_ms)),
  ].sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      a.subject.localeCompare(b.subject) ||
      a.title.localeCompare(b.title),
  );
  const level: HealthLevel = issues.some((i) => i.severity === 'critical')
    ? 'critical'
    : issues.some((i) => i.severity === 'warning')
      ? 'warning'
      : 'healthy';

  return {
    level,
    counts: {
      nodesActive: snapshot.agents.filter((a) => a.node_state === 'active').length,
      nodesTotal: snapshot.agents.length,
      controllersReachable: snapshot.controllers.filter((c) => c.reachable).length,
      controllersTotal: snapshot.controllers.length,
      quorumSize: snapshot.quorum_size,
      hasLeader: snapshot.controllers.some((c) => c.is_leader && c.reachable),
    },
    issues,
  };
}
