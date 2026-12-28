import * as React from 'react';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ConsoleAdminOp, ReplicaGroupView } from '@/lib/types';

export interface ReplicaGroupsCardProps {
  groups: ReplicaGroupView[];
  canOperate: boolean;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

/** Groups that refuse writes come first. */
export function ReplicaGroupsCard({
  groups,
  canOperate,
  onTriggerAdminOp,
}: ReplicaGroupsCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(
    [...groups].sort((a, b) => Number(b.sub_quorum_fail_closed) - Number(a.sub_quorum_fail_closed)),
    page,
    pageSize,
  );

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <CardTitle>{t('opsView.placement.groups')}</CardTitle>
      </CardHeader>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('topology.col_group')}</TableHead>
            <TableHead>{t('topology.col_state')}</TableHead>
            <TableHead>{t('opsView.placement.members')}</TableHead>
            <TableHead>{t('topology.col_leader')}</TableHead>
            <TableHead>{t('opsView.placement.scheme')}</TableHead>
            <TableHead className="text-right">{t('common.action')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableEmptyRow colSpan={6} message={t('empty.replica_groups')} />
          ) : (
            paged.rows.map((grp) => {
              const missing = grp.members.filter((m) => !m.reachable).map((m) => m.node_id);
              return (
                <TableRow key={grp.group_id}>
                  <TableCell className="min-w-0! font-code font-semibold whitespace-nowrap">{grp.group_id}</TableCell>
                  <TableCell>
                    <StatusLabel
                      state={grp.sub_quorum_fail_closed ? 'sub_quorum_fail_closed' : 'active'}
                      label={grp.sub_quorum_fail_closed ? t('opsView.placement.no_writes') : undefined}
                    />
                  </TableCell>
                  <TableCell className="whitespace-normal! tabular-nums">
                    {t('opsView.placement.members_value', {
                      reachable: grp.members.length - missing.length,
                      total: grp.members.length,
                      quorum: grp.quorum_size,
                    })}
                    {missing.length > 0 && (
                      <div className="text-xs text-warn">
                        {t('opsView.placement.missing')}{' '}
                        {missing.map((node, i) => (
                          <React.Fragment key={node}>
                            <span className="inline-block">
                              {node}
                              {i < missing.length - 1 && ','}
                            </span>{' '}
                          </React.Fragment>
                        ))}
                      </div>
                    )}
                  </TableCell>
                  <TableCell>
                    <div className="font-code md:w-max md:max-w-44">{grp.leader_node_id || grp.leader_replica || t('opsView.none')}</div>
                    <div className="text-xs text-ink3 tabular-nums">
                      {t('opsView.placement.term', { term: number(grp.term) })}
                    </div>
                  </TableCell>
                  <TableCell className="font-code">{grp.erasure || t('opsView.not_reported')}</TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      disabled={!canOperate || !grp.leader_node_id}
                      aria-label={t('opsView.placement.step_down_group', { group: grp.group_id })}
                      onClick={() =>
                        grp.leader_node_id &&
                        onTriggerAdminOp({
                          action: 'repl_step_down',
                          target_node_id: grp.leader_node_id,
                          group: grp.group_id,
                          expected_term: grp.term,
                        })
                      }
                    >
                      {t('opsView.placement.step_down')}
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })
          )}
        </TableBody>
      </Table>
      <PaginationBar
        total={groups.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        ariaLabel={t('topology.replica_groups_pagination')}
      />
    </Card>
  );
}
