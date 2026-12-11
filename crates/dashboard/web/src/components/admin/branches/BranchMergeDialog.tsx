import type * as React from 'react';
import { FormField } from '@/components/shared/FormField';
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { t } from '@/lib/i18n';
import type { BranchRef, MergeReport, MergeStrategy } from '@/lib/types';
import { formatDiffKey } from './BranchDiffDialog';

export interface BranchMergeDialogProps {
  source: BranchRef | null;
  target: string;
  strategy: MergeStrategy;
  branches: BranchRef[];
  busy: boolean;
  conflictReport: MergeReport | null;
  onTargetChange: (target: string) => void;
  onStrategyChange: (strategy: MergeStrategy) => void;
  onSubmit: (event: React.FormEvent) => void;
  onClose: () => void;
}

export function BranchMergeDialog({
  source,
  target,
  strategy,
  branches,
  busy,
  conflictReport,
  onTargetChange,
  onStrategyChange,
  onSubmit,
  onClose,
}: BranchMergeDialogProps) {
  return (
    <Dialog open={Boolean(source)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {t('branches.merge')}: {source?.branch_id}
          </DialogTitle>
          <DialogDescription>{t('branches.merge_desc')}</DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="min-w-0 space-y-3">
          <FormField label={t('branches.merge_target')} className="space-y-1">
            {(control) => (
              <Select value={target} onValueChange={onTargetChange} disabled={busy}>
                <SelectTrigger {...control}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="main">main</SelectItem>
                  {branches
                    .filter((b) => b.status === 'active' && b.branch_id !== source?.branch_id)
                    .map((b) => (
                      <SelectItem key={b.branch_id} value={b.branch_id}>
                        {b.branch_id}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
            )}
          </FormField>

          <FormField label={t('branches.strategy')} className="space-y-1">
            {(control) => (
              <Select
                value={strategy}
                onValueChange={(v) => onStrategyChange(v as MergeStrategy)}
                disabled={busy}
              >
                <SelectTrigger {...control}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="fail_on_conflict">fail_on_conflict</SelectItem>
                  <SelectItem value="prefer_branch">prefer_branch</SelectItem>
                  <SelectItem value="prefer_main">prefer_main</SelectItem>
                </SelectContent>
              </Select>
            )}
          </FormField>

          {conflictReport && <MergeConflictDetails report={conflictReport} />}

          <DialogFooter>
            <Button type="button" variant="secondary" onClick={onClose}>
              {t('op.cancel')}
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              {t('branches.merge')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function MergeConflictDetails({ report }: { report: MergeReport }) {
  return (
    <div className="space-y-2 rounded-lg border border-warn/40 p-3">
      <p role="alert" className="text-sm font-medium text-warn-strong">
        {t('branches.merge_not_committed', {
          source: report.source_branch,
          target: report.target_branch,
        })}
      </p>
      {report.conflicts.length > 0 && (
        <div
          className="max-h-48 overflow-auto rounded-md border border-line"
          role="region"
          aria-label={t('branches.merge_conflicts', { count: report.conflicts.length })}
          tabIndex={0}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('branches.col_key_hex')}</TableHead>
                <TableHead>{t('branches.col_change')}</TableHead>
                <TableHead>{t('branches.col_source_size')}</TableHead>
                <TableHead>{t('branches.col_target_size')}</TableHead>
                <TableHead>{t('branches.col_reason')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {report.conflicts.map((conflict) => {
                const label = formatDiffKey(conflict.key);
                return (
                  <TableRow key={label}>
                    <TableCell className="break-all font-code text-xs">{label}</TableCell>
                    <TableCell className="font-code text-xs">{conflict.change}</TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {conflict.branch_etag ?? '-'}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {conflict.main_etag ?? '-'}
                    </TableCell>
                    <TableCell className="break-words text-xs">
                      {conflict.base_etag ?? '-'}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}
