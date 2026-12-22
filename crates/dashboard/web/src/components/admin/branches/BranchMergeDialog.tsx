import type * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { Name } from '@/components/shared/Name';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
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
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BranchRef, MergeReport, MergeStrategy } from '@/lib/types';
import { changeText, formatDiffKey, VersionText } from './BranchDiffDialog';

export interface BranchMergeDialogProps {
  source: BranchRef | null;
  strategy: MergeStrategy;
  busy: boolean;
  conflictReport: MergeReport | null;
  onStrategyChange: (strategy: MergeStrategy) => void;
  onSubmit: (event: React.FormEvent) => void;
  onClose: () => void;
}

export function BranchMergeDialog({
  source,
  strategy,
  busy,
  conflictReport,
  onStrategyChange,
  onSubmit,
  onClose,
}: BranchMergeDialogProps) {
  return (
    <Dialog open={Boolean(source)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="wrap-anywhere">
            {t('adminDataView.branches.merge_title', { id: source?.branch_id ?? '' })}
          </DialogTitle>
          <DialogDescription>
            {source?.status === 'merging'
              ? t('adminDataView.branches.merge_resume')
              : t('adminDataView.branches.merge_desc', { n: number(source?.overlay_key_count) })}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="min-w-0 space-y-3">
          <FormField label={t('adminDataView.branches.merge_into')} className="space-y-1">
            {(control) => (
              <Input {...control} value="main" readOnly disabled={busy} className="font-code" />
            )}
          </FormField>

          <FormField label={t('adminDataView.branches.strategy')} className="space-y-1">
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
                  {(['fail_on_conflict', 'prefer_branch', 'prefer_main'] as const).map((value) => (
                    <SelectItem key={value} value={value}>
                      {t(`adminDataView.branches.strategy_${value}`)}
                    </SelectItem>
                  ))}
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
              {t('adminDataView.branches.merge')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function MergeConflictDetails({ report }: { report: MergeReport }) {
  return (
    <div className="space-y-2">
      <p role="alert" className="rounded-md bg-warn-soft px-3 py-2 text-sm text-ink">
        {t('adminDataView.branches.not_merged', {
          source: report.source_branch,
          target: report.target_branch,
        })}
      </p>
      {report.conflicts.length > 0 && (
        <div
          className="@container max-h-[40dvh] overflow-auto rounded-lg border border-line [&_th]:whitespace-normal"
          role="region"
          aria-label={t('adminDataView.branches.conflicts', { n: number(report.conflicts.length) })}
          tabIndex={0}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('adminDataView.branches.col_key')}</TableHead>
                <TableHead>{t('adminDataView.branches.col_change')}</TableHead>
                <TableHead>{t('adminDataView.branches.col_version_branch')}</TableHead>
                <TableHead>
                  {t('adminDataView.branches.col_version_in', { target: report.target_branch })}
                </TableHead>
                <TableHead>{t('adminDataView.branches.col_version_before')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {report.conflicts.map((conflict) => {
                const label = formatDiffKey(conflict.key);
                return (
                  <TableRow key={label}>
                    <TableCell>
                      <Name row>{label}</Name>
                    </TableCell>
                    <TableCell>{changeText(conflict.change)}</TableCell>
                    <TableCell>
                      <VersionText etag={conflict.branch_etag} />
                    </TableCell>
                    <TableCell>
                      <VersionText etag={conflict.main_etag} />
                    </TableCell>
                    <TableCell>
                      <VersionText etag={conflict.base_etag} />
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
