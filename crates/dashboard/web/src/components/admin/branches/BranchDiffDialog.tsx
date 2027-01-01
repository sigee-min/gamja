import { ArrowRight } from 'lucide-react';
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
import type { BranchDiffEntry, BranchDiffKind, BranchRef } from '@/lib/types';
import { BranchComparisonTable } from './BranchComparisonTable';
import { BRANCH_DIFF_REQUEST_LIMIT } from './useAdminBranches';

export interface BranchDiffDialogProps {
  source: BranchRef | null;
  target: string;
  branches: BranchRef[];
  entries: Settled<BranchDiffEntry[]> | null;
  loading: boolean;
  onTargetChange: (target: string) => void;
  onClose: () => void;
}

export function BranchDiffDialog({
  source,
  target,
  branches,
  entries,
  loading,
  onTargetChange,
  onClose,
}: BranchDiffDialogProps) {
  return (
    <Dialog open={Boolean(source)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="wrap-anywhere">
            {t('adminDataView.branches.diff_title', { id: source?.branch_id ?? '' })}
          </DialogTitle>
          <DialogDescription>{t('adminDataView.branches.diff_desc')}</DialogDescription>
        </DialogHeader>
        <div className="min-w-0 space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-code font-semibold wrap-anywhere">{source?.branch_id}</span>
            <ArrowRight aria-hidden className="h-4 w-4 text-ink3" />
            <Select value={target} onValueChange={onTargetChange}>
              <SelectTrigger
                className="w-56 font-code text-sm"
                aria-label={t('adminDataView.branches.diff_target')}
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="main">main</SelectItem>
                {branches
                  .filter((b) => b.branch_id !== source?.branch_id)
                  .map((b) => (
                    <SelectItem key={b.branch_id} value={b.branch_id}>
                      {b.branch_id}
                    </SelectItem>
                  ))}
              </SelectContent>
            </Select>
          </div>
          {loading ? (
            <p role="status" className="py-4 text-sm text-ink3">
              {t('adminDataView.branches.diff_loading')}
            </p>
          ) : entries === null ? null : !entries.ok ? (
            <ErrorState error={entries.error} subject={t('adminDataView.branches.diff_subject')} />
          ) : entries.value.length === 0 ? (
            <p className="py-4 text-sm text-ink3">{t('adminDataView.branches.diff_empty')}</p>
          ) : (
            <BranchDiffResults
              key={JSON.stringify([source?.branch_id, target])}
              entries={entries.value}
              target={target}
            />
          )}
        </div>
        <DialogFooter>
          <Button variant="secondary" onClick={onClose}>
            {t('common.close')}
          </Button>
        </DialogFooter>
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
