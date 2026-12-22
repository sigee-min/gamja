import { Check, CircleDashed, GitBranch, Minus, Trash2 } from 'lucide-react';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { RowActions } from '@/components/shared/RowActions';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { Resource } from '@/hooks/useResource';
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BranchRef, BranchStatus } from '@/lib/types';
import { cn } from '@/lib/utils';

export interface BranchListTableProps {
  branches: BranchRef[];
  resource: Resource<BranchRef[]>;
  metadataReady: boolean;
  /** Says why the list is empty: no branch at all, or none for the chosen filter. */
  emptyMessage: string;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
  onDiff: (branch: BranchRef) => void;
  onMerge: (branch: BranchRef) => void;
  onDelete: (branch: BranchRef) => void;
}

/** Steps in the life of a branch, not health: none of them is a warning. */
const STATES = {
  merging: { icon: CircleDashed, mark: 'text-accent', word: 'font-semibold' },
  active: { icon: GitBranch, mark: 'text-ink3', word: '' },
  merged: { icon: Check, mark: 'text-ok', word: '' },
  deleted: { icon: Minus, mark: 'text-ink3', word: 'text-ink3' },
} as const satisfies Record<BranchStatus, unknown>;

/** Open work first, finished branches last. */
export function sortBranches(branches: readonly BranchRef[]): BranchRef[] {
  const order = Object.keys(STATES);
  return [...branches].sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
}

function BranchState({ status }: { status: BranchStatus }) {
  const { icon: Icon, mark, word } = STATES[status];
  return (
    <span className={cn('inline-flex items-center gap-2 whitespace-nowrap', word)}>
      <Icon aria-hidden className={cn('h-4 w-4', mark)} />
      {t(`adminDataView.branches.state_${status}`)}
    </span>
  );
}

export function BranchListTable({
  branches,
  resource,
  metadataReady,
  emptyMessage,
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
  const subject = t('adminDataView.branches.subject');

  return (
    <>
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
            <TableHead>{t('adminDataView.branches.col_branch')}</TableHead>
            <TableHead>{t('common.status')}</TableHead>
            <TableHead className="text-right">{t('adminDataView.branches.col_changes')}</TableHead>
            <TableHead>{t('adminDataView.branches.col_data')}</TableHead>
            <TableHead>{t('adminDataView.branches.col_created')}</TableHead>
            <TableHead className="text-right">{t('common.actions')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableStateRow
              colSpan={6}
              subject={subject}
              loading={data === undefined && refreshing}
              error={data === undefined ? error : null}
              emptyMessage={emptyMessage}
              onRetry={() => void reload()}
            />
          ) : (
            paged.rows.map((branch) => (
              <TableRow key={branch.branch_id}>
                {/* On a phone the name fills its line, so every row has its actions on the next. */}
                <TableCell className="max-md:basis-full!">
                  <div className="font-semibold">
                    <Name row>{branch.branch_id}</Name>
                  </div>
                  <div className="text-xs text-ink3">
                    {t('adminDataView.branches.from', { parent: branch.parent_branch ?? 'main' })}
                  </div>
                </TableCell>
                <TableCell>
                  <BranchState status={branch.status} />
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {number(branch.overlay_key_count)}
                </TableCell>
                <TableCell>
                  <span className="text-ink3">{t(`adminDataView.kind.${branch.scope.kind}`)}</span>{' '}
                  <Name>{branch.scope.target}</Name>
                </TableCell>
                <TableCell className="min-w-26">{utcTimestamp(branch.created_at_ms)}</TableCell>
                <TableCell className="pl-0">
                  <div className="flex items-center justify-end">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="px-2"
                      disabled={!metadataReady}
                      onClick={() => onDiff(branch)}
                      aria-label={t('adminDataView.branches.compare_label', {
                        id: branch.branch_id,
                      })}
                    >
                      {t('adminDataView.branches.compare')}
                    </Button>
                    {(branch.status === 'active' || branch.status === 'merging') && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="px-2"
                        disabled={!metadataReady}
                        onClick={() => onMerge(branch)}
                        aria-label={t('adminDataView.branches.merge_label', {
                          id: branch.branch_id,
                        })}
                      >
                        {t('adminDataView.branches.merge')}
                      </Button>
                    )}
                    <RowActions
                      rowLabel={branch.branch_id}
                      menu={[
                        {
                          label: t('adminDataView.branches.delete'),
                          ariaLabel: t('adminDataView.branches.delete_label', {
                            id: branch.branch_id,
                          }),
                          icon: Trash2,
                          danger: true,
                          disabled: !metadataReady || branch.status === 'merging',
                          onClick: () => onDelete(branch),
                        },
                      ]}
                    />
                  </div>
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
        ariaLabel={t('adminDataView.branches.pages')}
      />
    </>
  );
}
