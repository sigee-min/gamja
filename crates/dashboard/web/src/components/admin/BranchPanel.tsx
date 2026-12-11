import * as React from 'react';
import { GitBranch, Plus } from 'lucide-react';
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
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { t } from '@/lib/i18n';
import type { BranchRef, BranchScopeKind, MergeReport, MergeStrategy } from '@/lib/types';
import { BranchCreateDialog } from './branches/BranchCreateDialog';
import { BranchDiffDialog } from './branches/BranchDiffDialog';
import { BranchListTable } from './branches/BranchListTable';
import { BranchMergeDialog } from './branches/BranchMergeDialog';
import { useAdminBranches } from './branches/useAdminBranches';

export interface BranchPanelProps {
  csrfToken: string;
  defaultScopeKind?: BranchScopeKind;
  refreshSignal?: number;
}

export function BranchPanel({
  csrfToken,
  defaultScopeKind = 'table',
  refreshSignal = 0,
}: BranchPanelProps) {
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
  const [pageSize, setPageSize] = React.useState(5);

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
    () => branchResource.data?.filter((b) => scopeFilter === 'all' || b.scope.kind === scopeFilter) ?? [],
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
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle className="flex items-center gap-2">
          <GitBranch className="h-4 w-4 text-muted" />
          <span>{t('branches.title')}</span>
        </CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={scopeFilter}
            onValueChange={(v) => {
              setScopeFilter(v as 'all' | BranchScopeKind);
              setPage(1);
            }}
          >
            <SelectTrigger size="sm" className="w-[150px]" aria-label={t('branches.scope_filter')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('branches.all_scopes')}</SelectItem>
              <SelectItem value="table">{t('branches.scope_table')}</SelectItem>
              <SelectItem value="bucket">{t('branches.scope_bucket')}</SelectItem>
              <SelectItem value="volume">{t('branches.scope_volume')}</SelectItem>
              <SelectItem value="namespace">{t('branches.scope_namespace')}</SelectItem>
            </SelectContent>
          </Select>
          <Button
            size="sm"
            variant="primary"
            disabled={!metadataReady}
            onClick={() => setCreateOpen(true)}
            icon={Plus}
          >
            {t('branches.new')}
          </Button>
        </div>
      </CardHeader>

      <BranchListTable
        branches={filtered}
        resource={branchResource}
        metadataReady={metadataReady}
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
        defaultScopeKind={defaultScopeKind}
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
            <AlertDialogTitle>{t('branches.delete')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('branches.delete_confirm', { id: deleteTarget?.branch_id ?? '' })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="danger"
              disabled={busy || !metadataReady}
              onClick={() => void handleDelete()}
            >
              {t('branches.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
