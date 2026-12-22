import * as React from 'react';
import { Search } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { UsageBar } from '@/components/admin/telemetry/UsageBar';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { byteText, latency, number, percent } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { AgentCardView, ConsoleAdminOp, NodeState } from '@/lib/types';
import { type HealthIssue, nodeIssues, NEARLY_FULL_PCT } from '../overview/clusterHealth';

const NODE_STATES: readonly NodeState[] = [
  'fenced',
  'degraded',
  'draining',
  'cordoned',
  'maintenance',
  'active',
];

const RANK = { critical: 0, warning: 1, info: 2 } as const;

interface NodeRow {
  agent: AgentCardView;
  issues: HealthIssue[];
  /** Lower is worse; healthy nodes come last. */
  rank: number;
}

interface Zone {
  name: string;
  nodes: number;
  unwell: number;
  used: number;
  capacity: number;
  rank: number;
}

export interface NodesTableCardProps {
  agents: AgentCardView[];
  capturedAtMs: number;
  onOpenDetail: (target: DetailTarget) => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

function describeNodes(agents: AgentCardView[], atMs: number) {
  const zones = new Map<string, Zone>();
  const rows = agents.map((agent): NodeRow => {
    const issues = nodeIssues(agent, atMs);
    const rank = Math.min(3, ...issues.map((issue) => RANK[issue.severity]));
    const name = agent.rack;
    const zone = zones.get(name) ?? { name, nodes: 0, unwell: 0, used: 0, capacity: 0, rank: 3 };
    zone.nodes += 1;
    zone.unwell += rank < RANK.info ? 1 : 0;
    zone.used += agent.disk.committed_bytes;
    zone.capacity += agent.disk.capacity_bytes;
    zone.rank = Math.min(zone.rank, rank);
    zones.set(name, zone);
    return { agent, issues, rank };
  });
  const zoneOf = (row: NodeRow) => zones.get(row.agent.rack)!;
  rows.sort(
    (a, b) =>
      zoneOf(a).rank - zoneOf(b).rank ||
      a.agent.rack.localeCompare(b.agent.rack) ||
      a.rank - b.rank ||
      a.agent.node_id.localeCompare(b.agent.node_id),
  );
  return { rows, zones };
}

/** Nodes by zone, the worst zone and the worst node first. */
export function NodesTableCard({
  agents,
  capturedAtMs,
  onOpenDetail,
  onTriggerAdminOp,
}: NodesTableCardProps) {
  const [query, setQuery] = React.useState('');
  const [stateFilter, setStateFilter] = React.useState('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(25);

  const { rows, zones } = React.useMemo(
    () => describeNodes(agents, capturedAtMs),
    [agents, capturedAtMs],
  );
  const q = query.trim().toLowerCase();
  const matching = rows.filter(
    ({ agent }) =>
      (stateFilter === 'all' || agent.node_state === stateFilter) &&
      [agent.node_id, agent.rack, agent.pool_id, agent.rpc_addr, agent.role].some((value) =>
        value.toLowerCase().includes(q),
      ),
  );
  const paged = paginateSlice(matching, page, pageSize);
  const shownZones = [...new Set(paged.rows.map(({ agent }) => agent.rack))];

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('nav.nodes')}</CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-52">
            <Search
              aria-hidden
              className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink3"
            />
            <Input
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder={t('opsView.nodes.search')}
              className="pl-8"
              aria-label={t('opsView.nodes.search')}
            />
          </div>
          <Select
            value={stateFilter}
            onValueChange={(v) => {
              setStateFilter(v);
              setPage(1);
            }}
          >
            <SelectTrigger className="w-40" aria-label={t('topology.state_filter')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('topology.all_states')}</SelectItem>
              {NODE_STATES.map((state) => (
                <SelectItem key={state} value={state}>
                  <StatusLabel state={state} />
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </CardHeader>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('topology.col_node')}</TableHead>
            <TableHead>{t('topology.col_state')}</TableHead>
            <TableHead>{t('opsView.space')}</TableHead>
            <TableHead>{t('opsView.memory')}</TableHead>
            <TableHead>{t('overview.kpi.p99_latency')}</TableHead>
            <TableHead className="text-right">{t('common.actions')}</TableHead>
          </TableRow>
        </TableHeader>
        {paged.rows.length === 0 && (
          <TableBody>
            <TableEmptyRow
              colSpan={6}
              message={t(agents.length === 0 ? 'opsView.nodes.none' : 'empty.nodes')}
            />
          </TableBody>
        )}
        {shownZones.map((name) => (
          <TableBody key={name}>
            <ZoneRow zone={zones.get(name)!} />
            {paged.rows
              .filter(({ agent }) => agent.rack === name)
              .map((row) => (
                <NodeTableRow
                  key={row.agent.node_id}
                  row={row}
                  onOpen={() => onOpenDetail({ kind: 'node', agent: row.agent })}
                  onTriggerAdminOp={onTriggerAdminOp}
                />
              ))}
          </TableBody>
        ))}
      </Table>
      <PaginationBar
        total={matching.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel={t('topology.nodes_pagination')}
      />
    </Card>
  );
}

function ZoneRow({ zone }: { zone: Zone }) {
  return (
    <TableRow className="bg-bg">
      <th scope="rowgroup" colSpan={6} className="px-4 py-2 text-left font-normal phone:p-0">
        <span className="font-semibold">{zone.name || t('opsView.nodes.no_zone')}</span>
        <span className="ml-3 text-ink3 tabular-nums">
          {t('opsView.nodes.zone_summary', {
            nodes: zone.nodes,
            pct: number(percent(zone.used, zone.capacity)),
            total: byteText(zone.capacity),
          })}
        </span>
        {zone.unwell > 0 && (
          <span className="ml-3 font-semibold text-warn">
            {t('opsView.nodes.zone_unwell', { n: zone.unwell })}
          </span>
        )}
      </th>
    </TableRow>
  );
}

function NodeTableRow({
  row: { agent, issues },
  onOpen,
  onTriggerAdminOp,
}: {
  row: NodeRow;
  onOpen: () => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}) {
  const node = agent.node_id;
  const { committed_bytes: used, capacity_bytes: capacity } = agent.disk;
  const usedPct = percent(used, capacity);
  const cordoned = agent.node_state === 'cordoned';
  // The state has its own column, so the lines under the name only add to it.
  const notes = issues.filter((issue) => issue.id !== `node:${node}:state`);
  return (
    <TableRow>
      <TableCell>
        <button
          type="button"
          onClick={onOpen}
          className="text-left font-code font-semibold hover:underline"
        >
          {node}
        </button>
        <div className="text-xs text-ink3">{agent.pool_id}</div>
        {notes.map((issue) => (
          <div key={issue.id} className="mt-1 max-w-md text-xs text-ink2">
            <span className="font-semibold">{issue.title}.</span> {issue.detail}
          </div>
        ))}
      </TableCell>
      <TableCell>
        <StatusLabel state={agent.node_state} />
      </TableCell>
      <TableCell className="tabular-nums">
        <div className="flex items-center gap-2">
          <UsageBar percent={usedPct} warn={usedPct >= NEARLY_FULL_PCT} className="w-16" />
          {number(usedPct)}%
        </div>
        <div className="text-xs text-ink3">{t('opsView.of', { used: byteText(used), total: byteText(capacity) })}</div>
      </TableCell>
      <TableCell className="tabular-nums">
        {number(percent(agent.memory.used_bytes, agent.memory.budget_bytes))}%
      </TableCell>
      <TableCell className="tabular-nums">
        {agent.p99_ms != null ? `${latency(agent.p99_ms)} ms` : t('opsView.not_measured')}
      </TableCell>
      <TableCell>
        <div className="flex justify-end gap-2">
          <Button
            size="sm"
            aria-label={t(cordoned ? 'opsView.nodes.uncordon_node' : 'opsView.nodes.cordon_node', { node })}
            onClick={() =>
              onTriggerAdminOp({
                action: cordoned ? 'node_uncordon' : 'node_cordon',
                target_node_id: node,
              })
            }
          >
            {t(cordoned ? 'opsView.uncordon' : 'opsView.cordon')}
          </Button>
          <Button
            size="sm"
            aria-label={t('opsView.nodes.drain_node', { node })}
            onClick={() => onTriggerAdminOp({ action: 'node_drain', target_node_id: node })}
          >
            {t('opsView.drain')}
          </Button>
        </div>
      </TableCell>
    </TableRow>
  );
}
