import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { AgentCardView, ClusterSnapshot } from '@/lib/types';
import { ClusterHealthPanel } from '@/views/admin/overview/ClusterHealthPanel';
import { computeClusterHealth, STALE_HEARTBEAT_MS } from '@/views/admin/overview/clusterHealth';
import { ControllersCard } from '@/views/admin/topology/ControllersCard';
import { FULL_CLUSTER_SNAPSHOT, SAMPLE_AGENT } from './fixtures';

function agent(overrides: Partial<AgentCardView>): AgentCardView {
  return { ...SAMPLE_AGENT, ...overrides };
}

function snapshotWith(overrides: Partial<ClusterSnapshot>): ClusterSnapshot {
  return { ...FULL_CLUSTER_SNAPSHOT, ...overrides };
}

const THREE_CONTROLLERS = [
  { replica_id: '01010101010101010101010101010101', node_id: 'ctrl-1', addr: '10.0.0.1:7001', is_leader: true, reachable: true, durable_order: 10 },
  { replica_id: '02020202020202020202020202020202', node_id: 'ctrl-2', addr: '10.0.0.2:7001', is_leader: false, reachable: true, durable_order: 10 },
  { replica_id: '03030303030303030303030303030303', node_id: 'ctrl-3', addr: '10.0.0.3:7001', is_leader: false, reachable: true, durable_order: 10 },
];

describe('computeClusterHealth', () => {
  it('reports a healthy cluster with no issues', () => {
    const health = computeClusterHealth(snapshotWith({ agents: [agent({})] }));
    expect(health.level).toBe('healthy');
    expect(health.issues).toEqual([]);
    expect(health.counts).toMatchObject({ nodesActive: 1, nodesTotal: 1, hasLeader: true });
  });

  it('flags lost controller quorum and a missing leader as critical', () => {
    const health = computeClusterHealth(
      snapshotWith({
        quorum_size: 2,
        controllers: THREE_CONTROLLERS.map((c, i) => ({ ...c, reachable: i === 2 })),
      }),
    );
    expect(health.level).toBe('critical');
    expect(health.issues.map((i) => i.id)).toEqual(['controllers:quorum', 'controllers:leader']);
  });

  it('warns about a single unreachable controller while quorum holds', () => {
    const health = computeClusterHealth(
      snapshotWith({
        quorum_size: 2,
        controllers: THREE_CONTROLLERS.map((c) => (c.node_id === 'ctrl-3' ? { ...c, reachable: false } : c)),
      }),
    );
    expect(health.level).toBe('warning');
    expect(health.issues).toHaveLength(1);
    expect(health.issues[0]).toMatchObject({ id: 'controller:ctrl-3', severity: 'warning' });
  });

  it('maps node states to severities and keeps operator states informational', () => {
    const health = computeClusterHealth(
      snapshotWith({
        agents: [
          agent({ node_id: 'n-fenced', node_state: 'fenced' }),
          agent({ node_id: 'n-degraded', node_state: 'degraded' }),
          agent({ node_id: 'n-cordoned', node_state: 'cordoned' }),
        ],
      }),
    );
    expect(health.issues.map((i) => [i.id, i.severity])).toEqual([
      ['node:n-fenced:state', 'critical'],
      ['node:n-degraded:state', 'warning'],
      ['node:n-cordoned:state', 'info'],
    ]);
    expect(health.counts.nodesActive).toBe(0);
  });

  it('treats info-only issues as healthy', () => {
    const health = computeClusterHealth(
      snapshotWith({ agents: [agent({ node_state: 'maintenance' })] }),
    );
    expect(health.level).toBe('healthy');
    expect(health.issues).toHaveLength(1);
  });

  it('flags a heartbeat that trails the snapshot by more than the threshold', () => {
    const at = FULL_CLUSTER_SNAPSHOT.captured_at_ms;
    const health = computeClusterHealth(
      snapshotWith({
        agents: [
          agent({ node_id: 'fresh', last_heartbeat_ms: at - STALE_HEARTBEAT_MS }),
          agent({ node_id: 'stale', last_heartbeat_ms: at - STALE_HEARTBEAT_MS - 1_000 }),
        ],
      }),
    );
    expect(health.issues.map((i) => i.id)).toEqual(['node:stale:heartbeat']);
  });

  it('surfaces replication fencing, unrecoverable and degraded stripes, and self-healer brakes', () => {
    const base = SAMPLE_AGENT.replication!;
    const health = computeClusterHealth(
      snapshotWith({
        agents: [
          agent({
            node_id: 'n1',
            replication: {
              ...base,
              fenced: true,
              last_reconcile: {
                stripes_healthy: 10,
                stripes_degraded: 2,
                stripes_unrecoverable: 1,
                stripes_repaired: 0,
                brake_triggered: { reason: 'too many unhealthy nodes' },
              },
            },
          }),
        ],
      }),
    );
    expect(health.level).toBe('critical');
    expect(health.issues.map((i) => [i.id, i.severity])).toEqual([
      ['node:n1:replica-fenced', 'critical'],
      ['node:n1:unrecoverable', 'critical'],
      ['node:n1:degraded-stripes', 'warning'],
      ['node:n1:brake', 'warning'],
    ]);
    expect(health.issues[3].detail).toBe('too many unhealthy nodes');
  });

  it('flags replica groups that fail closed below quorum', () => {
    const group = FULL_CLUSTER_SNAPSHOT.replica_groups[0];
    const health = computeClusterHealth(
      snapshotWith({ replica_groups: [{ ...group, sub_quorum_fail_closed: true }] }),
    );
    expect(health.issues).toEqual([
      expect.objectContaining({ id: 'group:grp-1:sub-quorum', severity: 'critical' }),
    ]);
  });
});

function renderPanel(overrides: Partial<ClusterSnapshot>) {
  const handlers = { onOpenDetail: vi.fn(), onNavigate: vi.fn() };
  const snapshot = snapshotWith(overrides);
  render(
    <ClusterHealthPanel
      {...handlers}
      health={computeClusterHealth(snapshot)}
      capturedAtMs={snapshot.captured_at_ms}
    />,
  );
  return handlers;
}

describe('ClusterHealthPanel', () => {
  it('shows a healthy summary', () => {
    renderPanel({ agents: [agent({})] });
    expect(screen.getByText('Nothing needs attention')).toBeInTheDocument();
    expect(screen.queryByRole('list', { name: 'Health issues' })).not.toBeInTheDocument();
  });

  it('lists issues by severity and routes node issues to the detail sheet and replica groups to Placement', () => {
    const degraded = agent({ node_id: 'n-degraded', node_state: 'degraded' });
    const group = FULL_CLUSTER_SNAPSHOT.replica_groups[0];
    const { onOpenDetail, onNavigate } = renderPanel({
      agents: [degraded],
      replica_groups: [{ ...group, sub_quorum_fail_closed: true }],
    });

    expect(screen.getByText('2 issues need attention')).toBeInTheDocument();
    const items = within(screen.getByRole('list', { name: 'Health issues' })).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent(/Critical.*Replica group grp-1.*Below quorum/);
    expect(items[1]).toHaveTextContent(/Warning.*n-degraded.*Degraded/);

    fireEvent.click(screen.getByRole('button', { name: 'Open node: n-degraded' }));
    expect(onOpenDetail).toHaveBeenCalledWith({ kind: 'node', agent: degraded });
    fireEvent.click(screen.getByRole('button', { name: 'Open placement: Replica group grp-1' }));
    expect(onNavigate).toHaveBeenCalledWith('topology/tiers');
  });

  it('explains each planned state once, after the urgent issues, and opens its node', () => {
    const planned = (['cordoned', 'draining', 'maintenance'] as const).map((node_state) => agent({ node_id: `n-${node_state}`, node_state }));
    const { onOpenDetail } = renderPanel({ agents: [...planned, agent({ node_id: 'n-z', node_state: 'fenced' })] });
    const [urgent, list] = screen.getAllByRole('list');
    expect(urgent).toHaveTextContent('n-z');
    expect(list).toHaveAccessibleName('Taken out on purpose');
    expect(within(list).getAllByRole('listitem').map((item) => item.textContent)).toEqual([
      'n-cordonedCordoned. It keeps its data and receives nothing new.',
      expect.stringMatching(/^n-drainingDraining\. Replica groups that this node leads .* is not moved, so .* safe to remove\.$/),
      'n-maintenanceIn maintenance. An operator took it out of service.',
    ]);
    for (const target of planned) {
      fireEvent.click(within(list).getByRole('button', { name: target.node_id }));
      expect(onOpenDetail).toHaveBeenLastCalledWith({ kind: 'node', agent: target });
    }
  });

  it('caps the visible list and expands the rest in place', async () => {
    const agents = Array.from({ length: 7 }, (_, i) => agent({ node_id: `n${i}`, node_state: 'degraded' }));
    const { onNavigate } = renderPanel({ agents });
    expect(screen.getAllByRole('listitem')).toHaveLength(5);
    fireEvent.click(screen.getByRole('button', { name: 'Show 2 more' }));
    expect(screen.getAllByRole('listitem')).toHaveLength(7);
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Open node: n5' })).toHaveFocus(),
    );
    expect(onNavigate).not.toHaveBeenCalled();
  });
});

it.each([
  { name: 'a reachable leader', up: [true, true, false], expected: ['0', '2', 'Unknown'] },
  { name: 'no reachable leader', up: [false, true, false], expected: Array(3).fill('Unknown') },
])('shows the durable orders behind with $name', ({ up, expected }) => {
  const peers = THREE_CONTROLLERS.map((c, i) => ({ ...c, reachable: up[i], durable_order: 10 - i * 2 }));
  render(<ControllersCard controllers={peers} quorumSize={2} />);
  const rows = screen.getAllByRole('row').slice(1);
  expect(rows.map((row) => within(row).getAllByRole('cell')[3].textContent)).toEqual(expected);
});
