import * as React from 'react';
import { ArrowRight } from 'lucide-react';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { Settled } from '@/lib/api';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BranchDiffEntry, BranchDiffKind, BranchRef, DiffKey } from '@/lib/types';
import { BRANCH_DIFF_REQUEST_LIMIT } from './useAdminBranches';

export function formatDiffKey(key: DiffKey): string {
  switch (key.service) {
    case 's3':
      return key.version_id
        ? `${key.bucket}/${key.key}@${key.version_id}`
        : `${key.bucket}/${key.key}`;
    case 'table':
      return `${key.table}:${JSON.stringify(key.pk)}`;
    case 'rdb':
      return `${key.table}:${JSON.stringify(key.pk)}`;
  }
}

export function changeText(change: BranchDiffKind): string {
  return t(`adminDataView.branches.change_${change}`);
}

/** A content hash: enough of it to compare two cells, all of it on hover. */
export function VersionText({ etag }: { etag: string | null | undefined }) {
  return (
    <span title={etag ?? undefined} className="block truncate font-code md:max-w-20">
      {etag ?? '-'}
    </span>
  );
}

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
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(25);
  const paged = paginateSlice(entries, page, pageSize);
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
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('adminDataView.branches.col_key')}</TableHead>
                <TableHead>{t('adminDataView.branches.col_change')}</TableHead>
                <TableHead>{t('adminDataView.branches.col_version_branch')}</TableHead>
                <TableHead>{t('adminDataView.branches.col_version_in', { target })}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.map((entry) => {
                const label = formatDiffKey(entry.key);
                return (
                  <TableRow key={label}>
                    <TableCell>
                      <Name row>{label}</Name>
                    </TableCell>
                    <TableCell>
                      {changeText(entry.change)}
                      {(entry.main_etag ?? null) !== (entry.base_etag ?? null) && (
                        <div className="text-xs font-semibold">
                          {t('adminDataView.branches.changed_too', { target })}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      <VersionText etag={entry.branch_etag} />
                    </TableCell>
                    <TableCell>
                      <VersionText etag={entry.main_etag} />
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
        <PaginationBar
          total={entries.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
        />
      </div>
    </div>
  );
}
