import { t } from '@/lib/i18n';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { CircleArrowDown } from 'lucide-react';
import * as React from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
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
import type { ConsoleAdminOp, ReplicaGroupView } from '@/lib/types';

export interface ReplicaGroupsCardProps {
  groups: ReplicaGroupView[];
  canOperate: boolean;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function ReplicaGroupsCard({
  groups,
  canOperate,
  onTriggerAdminOp,
}: ReplicaGroupsCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(groups, page, pageSize);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('topology.replica_groups_title')}</CardTitle>
      </CardHeader>
      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('topology.col_group')}</TableHead>
              <TableHead>{t('topology.col_leader')}</TableHead>
              <TableHead>{t('topology.col_term')}</TableHead>
              <TableHead>{t('topology.col_quorum')}</TableHead>
              <TableHead>{t('topology.col_erasure_scheme')}</TableHead>
              <TableHead>{t('common.status')}</TableHead>
              <TableHead className="text-right">{t('common.action')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={7} message={t('empty.replica_groups')} />
            ) : (
              paged.rows.map((grp) => (
                <TableRow key={grp.group_id}>
                  <TableCell className="font-code font-medium">{grp.group_id}</TableCell>
                  <TableCell className="font-code text-sm">
                    {grp.leader_node_id || grp.leader_replica || '-'}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {number(grp.term)}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {grp.members.filter((m) => m.reachable).length} / {number(grp.quorum_size)}
                  </TableCell>
                  <TableCell className="font-code text-sm">
                    {grp.erasure || t('state.unavailable', { subject: t('topology.col_erasure_scheme') })}
                  </TableCell>
                  <TableCell>
                    <StatusLabel
                      state={grp.sub_quorum_fail_closed ? 'sub_quorum_fail_closed' : 'active'}
                    />
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={!canOperate || !grp.leader_node_id}
                      onClick={() =>
                        grp.leader_node_id &&
                        onTriggerAdminOp({
                          action: 'repl_step_down',
                          target_node_id: grp.leader_node_id,
                          group: grp.group_id,
                          expected_term: grp.term,
                        })
                      }
                     icon={CircleArrowDown}>
                      {t('topology.step_down')}
                    </Button>
                  </TableCell>
                </TableRow>
              ))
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
      </div>
    </Card>
  );
}
