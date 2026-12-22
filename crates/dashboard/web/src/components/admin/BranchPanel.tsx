import * as React from 'react';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardHeader } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BranchRef, BranchScopeKind, MergeReport, MergeStrategy } from '@/lib/types';
import { BranchCreateDialog } from './branches/BranchCreateDialog';
import { BranchDiffDialog } from './branches/BranchDiffDialog';
import { BranchListTable, sortBranches } from './branches/BranchListTable';
import { BranchMergeDialog } from './branches/BranchMergeDialog';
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
    diffEntries,
    diffLoading,
    createBranch,
    runDiff,
    mergeBranch,
    deleteBranch,
  } = useAdminBranches(csrfToken, refreshSignal);

  const [scopeFilter, setScopeFilter] = React.useState<'all' | BranchScopeKind>('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [diffSource, setDiffSource] = React.useState<BranchRef | null>(null);
  const [diffTarget, setDiffTarget] = React.useState('main');
  const [mergeSource, setMergeSource] = React.useState<BranchRef | null>(null);
  const [mergeStrategy, setMergeStrategy] = React.useState<MergeStrategy>('fail_on_conflict');
  const [mergeConflictReport, setMergeConflictReport] = React.useState<MergeReport | null>(null);
  const mergeReq = useLatestRequest();
  const [deleteTarget, setDeleteTarget] = React.useState<BranchRef | null>(null);

  const branches = branchResource.data ?? [];
  const filtered = React.useMemo(
    () =>
      sortBranches(branchResource.data ?? []).filter(
        (b) => scopeFilter === 'all' || b.scope.kind === scopeFilter,
      ),
    [branchResource.data, scopeFilter],
  );

  const closeMerge = React.useCallback(() => {
    mergeReq.invalidate();
    setMergeSource(null);
    setMergeConflictReport(null);
  }, [mergeReq]);

  // A failed refresh must expose the retry notice, even if a metadata-dependent
  // dialog was already open when the refresh started.
  React.useEffect(() => {
    if (branchResource.status !== 'error') return;
    setCreateOpen(false);
    setDiffSource(null);
    closeMerge();
    setDeleteTarget(null);
  }, [branchResource.status, closeMerge]);

  async function handleMerge(event: React.FormEvent) {
    event.preventDefault();
    if (!mergeSource || busy || !metadataReady) return;
    const token = mergeReq.begin();
    setMergeConflictReport(null);
    const outcome = await mergeBranch(mergeSource.branch_id, mergeStrategy);
    if (!mergeReq.isCurrent(token)) return;
    if (outcome.kind === 'committed') closeMerge();
    if (outcome.kind === 'conflict') setMergeConflictReport(outcome.report);
  }

  async function handleDelete() {
    if (!deleteTarget || !metadataReady) return;
    const ok = await deleteBranch(deleteTarget.branch_id);
    if (ok) setDeleteTarget(null);
  }

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <Select
          value={scopeFilter}
          onValueChange={(value) => {
            setScopeFilter(value as 'all' | BranchScopeKind);
            setPage(1);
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
        branches={filtered}
        resource={branchResource}
        metadataReady={metadataReady}
        emptyMessage={t(
          scopeFilter === 'all' || branches.length === 0
            ? 'adminDataView.branches.empty'
            : 'adminDataView.branches.empty_kind',
        )}
        page={page}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
        onDiff={(b) => {
          setDiffSource(b);
          setDiffTarget('main');
          void runDiff(b.branch_id, 'main');
        }}
        onMerge={(b) => {
          mergeReq.invalidate();
          setMergeConflictReport(null);
          setMergeSource(b);
          setMergeStrategy('fail_on_conflict');
        }}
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

      <BranchDiffDialog
        source={diffSource}
        target={diffTarget}
        branches={branches}
        entries={diffEntries}
        loading={diffLoading}
        onTargetChange={(val) => {
          if (!metadataReady) return;
          setDiffTarget(val);
          if (diffSource) void runDiff(diffSource.branch_id, val);
        }}
        onClose={() => setDiffSource(null)}
      />

      <BranchMergeDialog
        source={mergeSource}
        strategy={mergeStrategy}
        busy={busy || !metadataReady}
        conflictReport={mergeConflictReport}
        onStrategyChange={setMergeStrategy}
        onSubmit={handleMerge}
        onClose={closeMerge}
      />

      <AlertDialog open={Boolean(deleteTarget)} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('adminDataView.branches.delete_title', { id: deleteTarget?.branch_id ?? '' })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {deleteTarget?.status === 'merged'
                ? t('adminDataView.branches.delete_merged')
                : t('adminDataView.branches.delete_open', {
                    n: number(deleteTarget?.overlay_key_count),
                  })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="danger"
              disabled={busy || !metadataReady}
              onClick={() => void handleDelete()}
            >
              {t('adminDataView.branches.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
