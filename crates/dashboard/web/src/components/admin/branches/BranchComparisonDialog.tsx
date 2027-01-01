import { ArrowRight } from 'lucide-react';
import { FormField } from '@/components/shared/FormField';
import { PaginationBar, useSlicePagination } from '@/components/shared/PaginationBar';
import { ErrorState } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import type { Settled } from '@/lib/api';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type {
  BranchDiffEntry,
  BranchDiffKind,
  BranchRef,
  MergeReport,
  MergeStrategy,
} from '@/lib/types';
import { BranchComparisonTable } from './BranchComparisonTable';
import { BRANCH_DIFF_REQUEST_LIMIT } from './useAdminBranches';

interface DiffComparison {
  mode: 'diff';
  source: BranchRef;
  target: string;
  /** Null until the answer is there. */
  entries: Settled<BranchDiffEntry[]> | null;
}

/** Merges only into main. */
export interface MergeComparison {
  mode: 'merge';
  source: BranchRef;
  strategy: MergeStrategy;
  conflicts: MergeReport | null;
}

export type BranchComparison = DiffComparison | MergeComparison;

interface BranchComparisonDialogProps {
  comparison: BranchComparison | null;
  branches: BranchRef[];
  busy: boolean;
  onChange: (next: MergeComparison | null) => void;
  onDiff: (source: BranchRef, target: string) => void;
  onMerge: (comparison: MergeComparison) => void;
}

export function BranchComparisonDialog({
  comparison,
  branches,
  busy,
  onChange,
  onDiff,
  onMerge,
}: BranchComparisonDialogProps) {
  const close = () => onChange(null);
  return (
    <Dialog open={comparison !== null} onOpenChange={close}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] max-w-3xl overflow-y-auto">
        {comparison && (
          <DialogHeader>
            <DialogTitle className="wrap-anywhere">
              {t(`adminDataView.branches.${comparison.mode}_title`, {
                id: comparison.source.branch_id,
              })}
            </DialogTitle>
            <DialogDescription>
              {comparison.mode === 'diff'
                ? t('adminDataView.branches.diff_desc')
                : comparison.source.status === 'merging'
                  ? t('adminDataView.branches.merge_resume')
                  : t('adminDataView.branches.merge_desc', {
                      n: number(comparison.source.overlay_key_count),
                    })}
            </DialogDescription>
          </DialogHeader>
        )}
        {comparison?.mode === 'diff' && (
          <>
            <div className="min-w-0 space-y-3">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="font-code font-semibold wrap-anywhere">
                  {comparison.source.branch_id}
                </span>
                <ArrowRight aria-hidden className="h-4 w-4 text-ink3" />
                <Select
                  value={comparison.target}
                  onValueChange={(target) => onDiff(comparison.source, target)}
                >
                  <SelectTrigger
                    className="w-56 font-code text-sm"
                    aria-label={t('adminDataView.branches.diff_target')}
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="main">main</SelectItem>
                    {branches
                      .filter((b) => b.branch_id !== comparison.source.branch_id)
                      .map((b) => (
                        <SelectItem key={b.branch_id} value={b.branch_id}>
                          {b.branch_id}
                        </SelectItem>
                      ))}
                  </SelectContent>
                </Select>
              </div>
              {comparison.entries === null ? (
                <p role="status" className="py-4 text-sm text-ink3">
                  {t('adminDataView.branches.diff_loading')}
                </p>
              ) : !comparison.entries.ok ? (
                <ErrorState
                  error={comparison.entries.error}
                  subject={t('adminDataView.branches.diff_subject')}
                />
              ) : comparison.entries.value.length === 0 ? (
                <p className="py-4 text-sm text-ink3">{t('adminDataView.branches.diff_empty')}</p>
              ) : (
                <BranchDiffResults entries={comparison.entries.value} target={comparison.target} />
              )}
            </div>
            <DialogFooter>
              <Button variant="secondary" onClick={close}>
                {t('common.close')}
              </Button>
            </DialogFooter>
          </>
        )}
        {comparison?.mode === 'merge' && (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              onMerge(comparison);
            }}
            className="min-w-0 space-y-3"
          >
            <FormField label={t('adminDataView.branches.merge_into')} className="space-y-1">
              {(control) => (
                <Input {...control} value="main" readOnly disabled={busy} className="font-code" />
              )}
            </FormField>

            <FormField label={t('adminDataView.branches.strategy')} className="space-y-1">
              {(control) => (
                <Select
                  value={comparison.strategy}
                  onValueChange={(strategy) =>
                    onChange({ ...comparison, strategy: strategy as MergeStrategy })
                  }
                  disabled={busy}
                >
                  <SelectTrigger {...control}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(['fail_on_conflict', 'prefer_branch', 'prefer_main'] as const).map(
                      (value) => (
                        <SelectItem key={value} value={value}>
                          {t(`adminDataView.branches.strategy_${value}`)}
                        </SelectItem>
                      ),
                    )}
                  </SelectContent>
                </Select>
              )}
            </FormField>

            {comparison.conflicts && <MergeConflictDetails report={comparison.conflicts} />}

            <DialogFooter>
              <Button type="button" variant="secondary" onClick={close}>
                {t('op.cancel')}
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {t('adminDataView.branches.merge')}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}

function BranchDiffResults({ entries, target }: { entries: BranchDiffEntry[]; target: string }) {
  const paged = useSlicePagination(entries, 25);
  const count = (change: BranchDiffKind) => entries.filter((e) => e.change === change).length;

  return (
    <div className="space-y-2">
      <p className="text-sm">
        {t('adminDataView.branches.diff_counts', {
          added: number(count('added')),
          modified: number(count('modified')),
          deleted: number(count('deleted')),
        })}
      </p>
      {entries.length >= BRANCH_DIFF_REQUEST_LIMIT && (
        <p role="status" className="text-sm font-medium text-warn">
          {t('adminDataView.branches.diff_limit', { n: number(BRANCH_DIFF_REQUEST_LIMIT) })}
        </p>
      )}
      <div className="overflow-hidden rounded-lg border border-line">
        <div className="@container max-h-[50dvh] overflow-y-auto">
          <BranchComparisonTable entries={paged.rows} target={target} mode="diff" />
        </div>
        <PaginationBar {...paged.barProps} />
      </div>
    </div>
  );
}

function MergeConflictDetails({ report }: { report: MergeReport }) {
  return (
    <div className="space-y-2">
      <h3 className="text-sm font-medium text-ink">
        {t('adminDataView.branches.conflicts', { n: number(report.conflicts.length) })}
      </h3>
      {report.conflicts.length > 0 && (
        <div
          className="@container max-h-[40dvh] overflow-auto rounded-lg border border-line [&_th]:whitespace-normal"
          role="region"
          aria-label={t('adminDataView.branches.conflicts', { n: number(report.conflicts.length) })}
          tabIndex={0}
        >
          <BranchComparisonTable
            entries={report.conflicts}
            target={report.target_branch}
            mode="conflicts"
          />
        </div>
      )}
    </div>
  );
}
