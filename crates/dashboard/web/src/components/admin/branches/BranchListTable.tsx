import { RowActions } from '@/components/shared/RowActions';
import { GitCompare, GitMerge, Trash2 } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import type { Resource } from '@/hooks/useResource';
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
import type { BranchRef } from '@/lib/types';

export interface BranchListTableProps {
  branches: BranchRef[];
  resource: Resource<BranchRef[]>;
  metadataReady: boolean;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
  onDiff: (branch: BranchRef) => void;
  onMerge: (branch: BranchRef) => void;
  onDelete: (branch: BranchRef) => void;
}

export function BranchListTable({
  branches,
  resource,
  metadataReady,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  onDiff,
  onMerge,
  onDelete,
}: BranchListTableProps) {
  const paged = paginateSlice(branches, page, pageSize);
  const { data, error, updatedAt, refreshing, reload } = resource;
  const subject = t('branches.title');

  return (
    <div className="overflow-hidden">
      {data !== undefined && error && (
        <StaleNotice
          error={error}
          subject={subject}
          updatedAt={updatedAt}
          onRetry={() => void reload()}
          retrying={refreshing}
          className="m-3"
        />
      )}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('branches.branch_id')}</TableHead>
            <TableHead>{t('branches.scope_kind')}</TableHead>
            <TableHead>{t('branches.base_gen')}</TableHead>
            <TableHead>{t('branches.overlay_keys')}</TableHead>
            <TableHead>{t('branches.status')}</TableHead>
            <TableHead className="text-right">{t('common.action')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableStateRow
              colSpan={6}
              subject={subject}
              loading={data === undefined && refreshing}
              error={data === undefined ? error : null}
              emptyMessage={t('branches.no_branches')}
              onRetry={() => void reload()}
            />
          ) : (
            paged.rows.map((b) => (
              <TableRow key={b.branch_id}>
                <TableCell className="font-code font-semibold">{b.branch_id}</TableCell>
                <TableCell className="font-code text-xs">
                  {b.scope.kind}:{b.scope.target}
                </TableCell>
                <TableCell className="tabular-nums text-xs">
                  g{number(b.base_generation)}
                </TableCell>
                <TableCell className="tabular-nums text-xs">
                  {number(b.overlay_key_count)}
                </TableCell>
                <TableCell>
                  <StatusLabel
                    state={b.status === 'active' ? 'active' : 'cordoned'}
                    label={b.status}
                  />
                </TableCell>
                <TableCell className="text-right">
                  <RowActions
                    rowLabel={b.branch_id}
                    inline={[
                      {
                        label: t('branches.diff'),
                        icon: GitCompare,
                        onClick: () => onDiff(b),
                        disabled: !metadataReady,
                      },
                      ...(b.status === 'active' || b.status === 'merging'
                        ? [
                            {
                              label: t('branches.merge'),
                              icon: GitMerge,
                              onClick: () => onMerge(b),
                              disabled: !metadataReady,
                            },
                          ]
                        : []),
                    ]}
                    menu={[
                      {
                        label: t('user.delete'),
                        ariaLabel: t('branches.delete_branch_label', { id: b.branch_id }),
                        icon: Trash2,
                        danger: true,
                        disabled: !metadataReady || b.status === 'merging',
                        onClick: () => onDelete(b),
                      },
                    ]}
                  />
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
      <PaginationBar
        total={branches.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        ariaLabel={t('branches.pagination')}
      />
    </div>
  );
}
