import { t } from '@/lib/i18n';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { formatItemPreview } from '@/components/shared/vectorQuery';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { formatTableKey, number } from '@/lib/format';
import type { HybridScoredItem, ScoredTableItem } from '@/lib/types';

export interface VectorResultsTableProps {
  hits: readonly (HybridScoredItem | ScoredTableItem)[];
  hasResult: boolean;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
}

export function VectorResultsTable({
  hits,
  hasResult,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
}: VectorResultsTableProps) {
  const pagedHits = paginateSlice(hits, page, pageSize);

  return (
    <div className="overflow-hidden rounded-lg border border-line">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>#</TableHead>
            <TableHead>{t('vector.col_key')}</TableHead>
            <TableHead>{t('vector.col_score')}</TableHead>
            <TableHead>{t('vector.col_dense_rank')}</TableHead>
            <TableHead>{t('vector.col_sparse_rank')}</TableHead>
            <TableHead>{t('vector.col_attributes')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pagedHits.rows.length === 0 ? (
            <TableEmptyRow
              colSpan={6}
              message={
                hasResult
                  ? t('vector.no_matches')
                  : t('vector.select_and_run')
              }
            />
          ) : (
            pagedHits.rows.map((hit, idx) => {
              const denseRank = 'dense_rank' in hit ? hit.dense_rank : null;
              const sparseRank = 'sparse_rank' in hit ? hit.sparse_rank : null;
              return (
                <TableRow key={`${pagedHits.window.start + idx}`}>
                  <TableCell className="tabular-nums">
                    #{pagedHits.window.start + idx + 1}
                  </TableCell>
                  <TableCell className="font-code">{formatTableKey(hit.key)}</TableCell>
                  <TableCell className="tabular-nums">
                    {Number.isFinite(hit.score) ? hit.score.toFixed(4) : '-'}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {denseRank != null ? `#${number(denseRank)}` : '-'}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {sparseRank != null ? `#${number(sparseRank)}` : '-'}
                  </TableCell>
                  <TableCell className="max-w-xs truncate font-code text-sm text-ink3">
                    {formatItemPreview(hit.item)}
                  </TableCell>
                </TableRow>
              );
            })
          )}
        </TableBody>
      </Table>
      <PaginationBar
        total={hits.length}
        page={pagedHits.window.page}
        pageSize={pageSize}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        ariaLabel={t('vector.results_pagination')}
      />
    </div>
  );
}
