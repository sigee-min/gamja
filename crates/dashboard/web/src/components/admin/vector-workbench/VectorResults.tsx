import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { QueryPlanBanner } from '@/components/shared/QueryPlanBanner';
import { SkeletonLines } from '@/components/shared/state';
import { formatItemPreview, readStringAttr } from '@/components/shared/vectorQuery';
import { formatTableKey, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { HybridScoredItem, ScoredTableItem } from '@/lib/types';
import type { VectorWorkbenchState } from './useWorkbenchState';

type Hit = HybridScoredItem | ScoredTableItem;

const EXCERPT_CHARS = 320;

/** The part of a stored text around the first word the person searched for. */
function excerpt(text: string, words: string[]): string {
  const lower = text.toLowerCase();
  const found = words.map((word) => lower.indexOf(word)).filter((index) => index >= 0);
  const start = Math.max(0, (found.length ? Math.min(...found) : 0) - 60);
  const part = text
    .slice(start, start + EXCERPT_CHARS)
    .replace(/^[\udc00-\udfff]|[\ud800-\udbff]$/g, '');
  return `${start > 0 ? '…' : ''}${part}${start + EXCERPT_CHARS < text.length ? '…' : ''}`;
}

/** Marks the searched words, so the eye finds why a row matched. */
function MatchedText({ text, words }: { text: string; words: string[] }) {
  if (words.length === 0) return text;
  const pattern = words.map((word) => word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  return text.split(new RegExp(`(${pattern})`, 'giu')).map((part, i) =>
    i % 2 === 1 ? (
      <mark key={i} className="bg-transparent font-semibold text-ink underline">
        {part}
      </mark>
    ) : (
      part
    ),
  );
}

function ResultRow({
  hit,
  position,
  textAttribute,
  words,
}: {
  hit: Hit;
  position: number;
  textAttribute: string | undefined;
  words: string[];
}) {
  // Only the shown rows are read, and of a large row only what is shown.
  const text =
    textAttribute && hit.item && textAttribute in hit.item
      ? readStringAttr(hit.item, textAttribute)
      : null;
  const ranks =
    'sparse_rank' in hit && words.length > 0
      ? { vector: hit.dense_rank, text: hit.sparse_rank }
      : null;

  return (
    <li className="grid grid-cols-[2rem_minmax(0,1fr)_auto] gap-x-2 gap-y-1 border-t border-line px-4 py-3 text-sm">
      <span className="tabular-nums text-ink3">{number(position)}</span>
      <span className="font-code font-semibold wrap-anywhere">{formatTableKey(hit.key)}</span>
      <span className="tabular-nums">
        <span className="sr-only">{t('adminDataView.vector.score')} </span>
        {Number.isFinite(hit.score) ? hit.score.toFixed(4) : '-'}
      </span>
      <div className="col-start-2 col-end-4 space-y-1 text-ink2">
        <p className={text ? 'line-clamp-3 wrap-anywhere' : 'line-clamp-3 font-code wrap-anywhere'}>
          {text ? (
            <MatchedText text={excerpt(text, words)} words={words} />
          ) : (
            formatItemPreview(hit.item)
          )}
        </p>
        {ranks && (
          <p className="text-xs text-ink3">
            {t('adminDataView.vector.ranks', {
              vector: ranks.vector == null ? '-' : number(ranks.vector),
              text: ranks.text == null ? '-' : number(ranks.text),
            })}
          </p>
        )}
      </div>
    </li>
  );
}

function Note({ children }: { children: string }) {
  return <p className="px-4 py-8 text-sm text-ink3">{children}</p>;
}

export function VectorResults({ state }: { state: VectorWorkbenchState }) {
  const { activeTable, result, page, pageSize } = state;

  if (!activeTable) return <Note>{t('adminDataView.vector.no_table')}</Note>;
  if (state.busy) return <SkeletonLines lines={5} className="p-4" />;
  if (state.error) {
    return (
      <p
        role="alert"
        className="m-4 rounded-md bg-bad-soft px-3 py-2 text-sm text-bad wrap-anywhere"
      >
        {state.error}
      </p>
    );
  }
  if (!result) return <Note>{t('adminDataView.vector.not_run')}</Note>;

  const paged = paginateSlice<Hit>(result.items, page, pageSize);
  const words =
    state.mode === 'bm25_rrf' ? state.textQuery.toLowerCase().split(/\s+/).filter(Boolean) : [];

  return (
    <>
      {result.items.length === 0 ? (
        <Note>
          {t(
            state.payloadOp === 'none'
              ? 'adminDataView.vector.no_match'
              : 'adminDataView.vector.no_match_filter',
          )}
        </Note>
      ) : (
        <>
          <div
            aria-hidden
            className="grid grid-cols-[2rem_minmax(0,1fr)_auto] gap-x-2 px-4 py-2 text-xs text-ink3"
          >
            <span className="col-start-2">{t('adminDataView.vector.key')}</span>
            <span>{t('adminDataView.vector.score')}</span>
          </div>
          <ol>
            {paged.rows.map((hit, idx) => (
              <ResultRow
                key={paged.window.start + idx}
                hit={hit}
                position={paged.window.start + idx + 1}
                textAttribute={activeTable.sparse_indexes[0]?.attribute}
                words={words}
              />
            ))}
          </ol>
          <PaginationBar
            total={result.items.length}
            page={paged.window.page}
            pageSize={pageSize}
            onPageChange={state.setPage}
            onPageSizeChange={state.setPageSize}
            ariaLabel={t('adminDataView.vector.pages')}
          />
        </>
      )}
      {result.plan && (
        <div className="border-t border-line p-4">
          <QueryPlanBanner plan={result.plan} />
        </div>
      )}
    </>
  );
}
