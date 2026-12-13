import * as React from 'react';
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
import { t } from '@/lib/i18n';
import type { BranchDiffEntry, BranchRef, DiffKey } from '@/lib/types';
import { BRANCH_DIFF_REQUEST_LIMIT } from './useAdminBranches';

export function formatDiffKey(key: DiffKey): string {
  switch (key.service) {
    case 's3':
      return key.version_id ? `${key.bucket}/${key.key}@${key.version_id}` : `${key.bucket}/${key.key}`;
    case 'table':
      return `${key.table}:${JSON.stringify(key.pk)}`;
    case 'rdb':
      return `${key.table}:${JSON.stringify(key.pk)}`;
  }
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
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>
            {t('branches.diff')}: {source?.branch_id} vs {target}
          </DialogTitle>
          <DialogDescription>{t('branches.diff_desc')}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Select value={target} onValueChange={onTargetChange}>
              <SelectTrigger className="w-56 font-code text-xs" aria-label={t('branches.diff_target')}>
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
            <div role="status" className="rounded-lg border border-line p-4 text-center text-xs text-muted">
              {t('branches.computing_diff')}
            </div>
          ) : entries === null ? null : !entries.ok ? (
            <ErrorState error={entries.error} subject={t('branches.diff')} />
          ) : entries.value.length === 0 ? (
            <div className="rounded-lg border border-line p-4 text-center text-xs text-muted">
              {t('branches.no_diffs')}
            </div>
          ) : (
            <BranchDiffResults key={JSON.stringify([source?.branch_id, target])} entries={entries.value} />
          )}
        </div>
        <DialogFooter>
          <Button variant="primary" onClick={onClose}>
            {t('common.close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function BranchDiffResults({ entries }: { entries: BranchDiffEntry[] }) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(25);
  const paged = paginateSlice(entries, page, pageSize);

  return (
    <div className="space-y-2">
      {entries.length >= BRANCH_DIFF_REQUEST_LIMIT && (
        <p role="status" className="text-xs font-medium text-warn-strong">
          {t(
            'branches.diff_limit_reached',
            `Result limit reached (${BRANCH_DIFF_REQUEST_LIMIT} entries). This comparison may be incomplete.`,
          )}
        </p>
      )}
      <div className="overflow-hidden rounded-lg border border-line">
        <div className="max-h-64 overflow-y-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('branches.col_key_hex')}</TableHead>
                <TableHead>{t('branches.col_change')}</TableHead>
                <TableHead>{t('branches.col_sizes')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.map((entry) => {
                const label = formatDiffKey(entry.key);
                return (
                  <TableRow key={label}>
                    <TableCell className="font-code text-xs">{label}</TableCell>
                    <TableCell className="font-code text-xs uppercase">{entry.change}</TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {entry.branch_etag ?? '-'} / {entry.main_etag ?? '-'}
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
