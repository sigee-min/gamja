import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { t } from '@/lib/i18n';
import { RowActions } from '@/components/shared/RowActions';
import * as React from 'react';
import { ArrowDownToLine, Ban, CircleCheck, Search } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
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
import type { AgentCardView, ConsoleAdminOp } from '@/lib/types';

export interface NodesTableCardProps {
  agents: AgentCardView[];
  onOpenDetail: (target: DetailTarget) => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function NodesTableCard({
  agents,
  onOpenDetail,
  onTriggerAdminOp,
}: NodesTableCardProps) {
  const [query, setQuery] = React.useState('');
  const [zoneFilter, setZoneFilter] = React.useState('all');
  const [stateFilter, setStateFilter] = React.useState('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);

  const zones = React.useMemo(() => {
    const set = new Set<string>();
    for (const a of agents) {
      if (a.rack) set.add(a.rack);
    }
    return Array.from(set).sort();
  }, [agents]);

  const filteredNodes = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return agents.filter((a) => {
      if (zoneFilter !== 'all' && a.rack !== zoneFilter) return false;
      if (stateFilter !== 'all' && a.node_state !== stateFilter) return false;
      if (!q) return true;
      return `${a.node_id ?? ''} ${a.rack ?? ''} ${a.pool_id ?? ''} ${a.rpc_addr ?? ''} ${a.role ?? ''}`
        .toLowerCase()
        .includes(q);
    });
  }, [agents, query, zoneFilter, stateFilter]);

  const paged = paginateSlice(filteredNodes, page, pageSize);

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle>{t('topology.nodes_title')}</CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-52">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink3" />
            <Input
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder={t('topology.search_nodes_placeholder')}
              className="pl-8"
              aria-label={t('topology.search_nodes')}
            />
          </div>

          <Select
            value={zoneFilter}
            onValueChange={(v) => {
              setZoneFilter(v);
              setPage(1);
            }}
          >
            <SelectTrigger className="w-[140px]" aria-label={t('topology.zone_filter')}>
              <SelectValue placeholder={t('topology.all_zones')} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('topology.all_zones')}</SelectItem>
              {zones.map((z) => (
                <SelectItem key={z} value={z}>
                  {z}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={stateFilter}
            onValueChange={(v) => {
              setStateFilter(v);
              setPage(1);
            }}
          >
            <SelectTrigger className="w-[140px]" aria-label={t('topology.state_filter')}>
              <SelectValue placeholder={t('topology.all_states')} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('topology.all_states')}</SelectItem>
              <SelectItem value="active">{t('cluster.state.active')}</SelectItem>
              <SelectItem value="degraded">{t('cluster.state.degraded')}</SelectItem>
              <SelectItem value="cordoned">{t('cluster.state.cordoned')}</SelectItem>
              <SelectItem value="draining">{t('cluster.state.draining')}</SelectItem>
              <SelectItem value="maintenance">{t('cluster.state.maintenance')}</SelectItem>
              <SelectItem value="fenced">{t('cluster.state.fenced')}</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </CardHeader>

      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('topology.col_node')}</TableHead>
              <TableHead>{t('topology.col_zone_pool')}</TableHead>
              <TableHead>{t('topology.col_state')}</TableHead>
              <TableHead>{t('topology.col_disk_used')}</TableHead>
              <TableHead>{t('topology.col_ram_lease')}</TableHead>
              <TableHead>p99</TableHead>
              <TableHead className="text-right">{t('common.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={7} message={t('empty.nodes')} />
            ) : (
              paged.rows.map((agent) => {
                const diskPct = percent(agent.disk.committed_bytes, agent.disk.capacity_bytes);
                const memPct = percent(agent.memory.used_bytes, agent.memory.budget_bytes);
                const isCordoned = agent.node_state === 'cordoned';
                return (
                  <TableRow
                    key={agent.node_id}
                    className="cursor-pointer"
                    onClick={() => onOpenDetail({ kind: 'node', agent })}
                  >
                    <TableCell>
                      <div className="font-code font-semibold text-ink">
                        {agent.node_id}
                      </div>
                      <div className="font-code text-xs text-ink3">
                        {agent.rpc_addr}
                      </div>
                    </TableCell>
                    <TableCell className="font-code text-sm">
                      {agent.rack || '-'} / {agent.pool_id || '-'}
                    </TableCell>
                    <TableCell>
                      <StatusLabel state={agent.node_state} />
                    </TableCell>
                    <TableCell className="tabular-nums text-sm">
                      {byteText(agent.disk.committed_bytes)} ({number(diskPct, 0)}%)
                    </TableCell>
                    <TableCell className="tabular-nums text-sm">
                      {byteText(agent.memory.used_bytes)} ({number(memPct, 0)}%)
                    </TableCell>
                    <TableCell className="tabular-nums text-sm">
                      {agent.p99_ms != null ? `${latency(agent.p99_ms)} ms` : '-'}
                    </TableCell>
                    <TableCell className="text-right">
                      <div
                        className="inline-flex items-center gap-2"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <RowActions
                          rowLabel={agent.node_id}
                          inline={[
                            {
                              label: t(isCordoned ? 'op.uncordon' : 'op.cordon'),
                              icon: isCordoned ? CircleCheck : Ban,
                              onClick: () =>
                                onTriggerAdminOp({
                                  action: isCordoned ? 'node_uncordon' : 'node_cordon',
                                  target_node_id: agent.node_id,
                                }),
                            },
                          ]}
                          menu={[
                            {
                              label: t('op.drain_node'),
                              icon: ArrowDownToLine,
                              danger: true,
                              onClick: () =>
                                onTriggerAdminOp({
                                  action: 'node_drain',
                                  target_node_id: agent.node_id,
                                }),
                            },
                          ]}
                        />
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={filteredNodes.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('topology.nodes_pagination')}
        />
      </div>
    </Card>
  );
}
