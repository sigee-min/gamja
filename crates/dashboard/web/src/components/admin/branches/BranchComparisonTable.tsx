import { Name } from '@/components/shared/Name';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { t } from '@/lib/i18n';
import type { BranchDiffEntry, DiffKey } from '@/lib/types';

function formatDiffKey(key: DiffKey): string {
  switch (key.service) {
    case 's3':
      return key.version_id
        ? `${key.bucket}/${key.key}@${key.version_id}`
        : `${key.bucket}/${key.key}`;
    case 'table':
    case 'rdb':
      return `${key.table}:${JSON.stringify(key.pk)}`;
  }
}

/** A content hash: enough of it to compare two cells, all of it on hover. */
function VersionText({ etag }: { etag: string | null | undefined }) {
  return (
    <span title={etag ?? undefined} className="block truncate font-code md:max-w-20">
      {etag ?? '-'}
    </span>
  );
}

interface BranchComparisonTableProps {
  entries: BranchDiffEntry[];
  target: string;
  /** `diff` marks keys the target changed too; `conflicts` adds the version before the branch. */
  mode: 'diff' | 'conflicts';
}

export function BranchComparisonTable({ entries, target, mode }: BranchComparisonTableProps) {
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t('adminDataView.branches.col_key')}</TableHead>
          <TableHead>{t('adminDataView.branches.col_change')}</TableHead>
          <TableHead>{t('adminDataView.branches.col_version_branch')}</TableHead>
          <TableHead>{t('adminDataView.branches.col_version_in', { target })}</TableHead>
          {mode === 'conflicts' && (
            <TableHead>{t('adminDataView.branches.col_version_before')}</TableHead>
          )}
        </TableRow>
      </TableHeader>
      <TableBody>
        {entries.map((entry) => {
          const label = formatDiffKey(entry.key);
          return (
            <TableRow key={label}>
              <TableCell>
                <Name row>{label}</Name>
              </TableCell>
              <TableCell>
                {t(`adminDataView.branches.change_${entry.change}`)}
                {mode === 'diff' && (entry.main_etag ?? null) !== (entry.base_etag ?? null) && (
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
              {mode === 'conflicts' && (
                <TableCell>
                  <VersionText etag={entry.base_etag} />
                </TableCell>
              )}
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}
