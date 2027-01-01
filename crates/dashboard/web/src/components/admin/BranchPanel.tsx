import * as React from 'react';
import { ConfirmationDialog } from '@/components/shared/ActionConfirmation';
import { Button } from '@/components/ui/button';
import { Card, CardHeader } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BranchRef, BranchScopeKind } from '@/lib/types';
import {
  type BranchComparison,
  BranchComparisonDialog,
  type MergeComparison,
} from './branches/BranchComparisonDialog';
import { BranchCreateDialog } from './branches/BranchCreateDialog';
import { useSlicePagination } from '@/components/shared/PaginationBar';
import { BranchListTable, sortBranches } from './branches/BranchListTable';
import { useAdminBranches } from './branches/useAdminBranches';

export interface BranchPanelProps {
  csrfToken: string;
  refreshSignal?: number;
}

export function BranchPanel({ csrfToken, refreshSignal = 0 }: BranchPanelProps) {
  const {
    branchResource,
    metadataReady,
    busy,
    createBranch,
    diffBranches,
    mergeBranch,
    deleteBranch,
  } = useAdminBranches(csrfToken, refreshSignal);

  const [scopeFilter, setScopeFilter] = React.useState<'all' | BranchScopeKind>('all');

  const [createOpen, setCreateOpen] = React.useState(false);
  const [comparison, setComparison] = React.useState<BranchComparison | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<BranchRef | null>(null);

  const branches = branchResource.data ?? [];
  const filtered = React.useMemo(
    () =>
      sortBranches(branchResource.data ?? []).filter(
        (b) => scopeFilter === 'all' || b.scope.kind === scopeFilter,
      ),
    [branchResource.data, scopeFilter],
  );
  const paged = useSlicePagination(filtered, 10);

  // A failed refresh must expose the retry notice, even if a metadata-dependent
  // dialog was already open when the refresh started.
  React.useEffect(() => {
    if (branchResource.status !== 'error') return;
    setCreateOpen(false);
    setComparison(null);
    setDeleteTarget(null);
  }, [branchResource.status]);

  /** An answer belongs to the selection that asked; any other one has taken its place since. */
  function answer(asked: BranchComparison, next: BranchComparison | null) {
    setComparison((current) => (current === asked ? next : current));
  }

  async function diff(source: BranchRef, target: string) {
    if (!metadataReady) return;
    const asked: BranchComparison = { mode: 'diff', source, target, entries: null };
    setComparison(asked);
    answer(asked, { ...asked, entries: await diffBranches(source.branch_id, target) });
  }

  async function merge(selected: MergeComparison) {
    if (busy || !metadataReady) return;
    const asked = { ...selected, conflicts: null };
    setComparison(asked);
    const outcome = await mergeBranch(asked.source.branch_id, asked.strategy);
    if (outcome.kind === 'committed') answer(asked, null);
    if (outcome.kind === 'conflict') answer(asked, { ...asked, conflicts: outcome.report });
  }

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <Select
          value={scopeFilter}
          onValueChange={(value) => {
            setScopeFilter(value as 'all' | BranchScopeKind);
            paged.resetPage();
          }}
        >
          <SelectTrigger className="w-44" aria-label={t('adminDataView.branches.filter')}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {(['all', 'table', 'bucket', 'volume', 'namespace'] as const).map((kind) => (
              <SelectItem key={kind} value={kind}>
                {t(`adminDataView.kind.${kind}`)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button variant="primary" disabled={!metadataReady} onClick={() => setCreateOpen(true)}>
          {t('adminDataView.branches.new')}
        </Button>
      </CardHeader>

      <BranchListTable
        pagination={paged}
        resource={branchResource}
        metadataReady={metadataReady}
        emptyMessage={t(
          scopeFilter === 'all' || branches.length === 0
            ? 'adminDataView.branches.empty'
            : 'adminDataView.branches.empty_kind',
        )}
        onDiff={(source) => void diff(source, 'main')}
        onMerge={(source) =>
          setComparison({ mode: 'merge', source, strategy: 'fail_on_conflict', conflicts: null })
        }
        onDelete={setDeleteTarget}
      />

      <BranchCreateDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        defaultScopeKind="table"
        branches={branches}
        busy={busy || !metadataReady}
        onSubmit={createBranch}
      />

      <BranchComparisonDialog
        comparison={comparison}
        branches={branches}
        busy={busy || !metadataReady}
        onChange={setComparison}
        onDiff={(source, target) => void diff(source, target)}
        onMerge={(selected) => void merge(selected)}
      />

      <ConfirmationDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title={t('adminDataView.branches.delete_title', { id: deleteTarget?.branch_id ?? '' })}
        description={
          deleteTarget?.status === 'merged'
            ? t('adminDataView.branches.delete_merged')
            : t('adminDataView.branches.delete_open', { n: number(deleteTarget?.overlay_key_count) })
        }
        actionLabel={t('adminDataView.branches.delete')}
        disabled={busy || !metadataReady}
        onConfirm={() => deleteTarget && void deleteBranch(deleteTarget.branch_id)}
      />
    </Card>
  );
}
