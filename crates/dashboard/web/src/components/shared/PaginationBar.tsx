import * as React from 'react';
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from 'lucide-react';
import { IconButton } from '@/components/ui/icon-button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import type { CursorNavigation } from '@/hooks/useCursorPage';
import type { Locale } from '@/lib/types';

const DEFAULT_PAGE_SIZE_OPTIONS = [5, 10, 25, 50] as const;

export interface PageWindow {
  page: number;
  pages: number;
  start: number;
  end: number;
  total: number;
  pageSize: number;
}

export function computePageWindow(total: number, requested = 1, pageSize = 10): PageWindow {
  const safeSize = Math.max(1, Number.isFinite(pageSize) ? pageSize : 10);
  const pages = Math.max(1, Math.ceil(total / safeSize));
  const page = Math.min(pages, Math.max(1, Number.isSafeInteger(requested) ? requested : 1));
  const start = (page - 1) * safeSize;
  const end = Math.min(start + safeSize, total);
  return { page, pages, start, end, total, pageSize: safeSize };
}

export function paginateSlice<T>(items: readonly T[], page: number, pageSize: number): {
  rows: T[];
  window: PageWindow;
} {
  const window = computePageWindow(items.length, page, pageSize);
  return {
    rows: items.slice(window.start, window.end),
    window,
  };
}

export interface PaginationBarProps {
  total: number;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
  pageSizeOptions?: readonly number[];
  ariaLabel?: string;
  className?: string;
}

export interface SlicePagination<T> {
  rows: T[];
  window: PageWindow;
  setPage: React.Dispatch<React.SetStateAction<number>>;
  setPageSize: React.Dispatch<React.SetStateAction<number>>;
  resetPage: () => void;
  barProps: PaginationBarProps;
}

export function useSlicePagination<T>(
  items: readonly T[],
  defaultPageSize = 10,
): SlicePagination<T> {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(defaultPageSize);
  const { rows, window } = paginateSlice(items, page, pageSize);
  const resetPage = React.useCallback(() => setPage(1), []);
  return {
    rows,
    window,
    setPage,
    setPageSize,
    resetPage,
    barProps: {
      total: window.total,
      page: window.page,
      pageSize,
      onPageChange: setPage,
      onPageSizeChange: setPageSize,
    },
  };
}

export function PaginationBar({
  total,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = DEFAULT_PAGE_SIZE_OPTIONS,
  ariaLabel = t('pagination.table'),
  className,
}: PaginationBarProps) {
  const win = computePageWindow(total, page, pageSize);
  // Nothing to page through or resize: every row fits even at the smallest page size.
  if (win.pages === 1 && win.total <= Math.min(...pageSizeOptions)) return null;
  const rangeLabel = win.total > 0 ? `${win.start + 1}-${win.end} / ${win.total}` : '0 / 0';

  return (
    <nav
      aria-label={ariaLabel}
      className={cn(
        'flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3 text-sm text-ink3',
        className,
      )}
    >
      <div className="flex items-center gap-3">
        <span className="tabular-nums text-ink">{rangeLabel}</span>
        <div className="flex items-center gap-2">
          <span>{t('pagination.rows')}</span>
          <Select
            value={String(win.pageSize)}
            onValueChange={(val) => {
              const next = Number(val);
              if (Number.isFinite(next) && next > 0) {
                onPageSizeChange(next);
                onPageChange(1);
              }
            }}
          >
            <SelectTrigger
              size="sm"
              aria-label={t('pagination.rows')}
              className="w-20 tabular-nums"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {pageSizeOptions.map((opt) => (
                <SelectItem key={opt} value={String(opt)}>
                  {opt}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      <div className="flex items-center gap-2">
        <IconButton
          icon={ChevronsLeft}
          label={t('pagination.first')}
          variant="ghost"
          disabled={win.page <= 1}
          onClick={() => onPageChange(1)}
        />
        <IconButton
          icon={ChevronLeft}
          label={t('pagination.prev')}
          variant="ghost"
          disabled={win.page <= 1}
          onClick={() => onPageChange(Math.max(1, win.page - 1))}
        />
        <span className="px-2 tabular-nums text-ink">
          {t('pagination.page_of', { page: win.page, pages: win.pages })}
        </span>
        <IconButton
          icon={ChevronRight}
          label={t('pagination.next')}
          variant="ghost"
          disabled={win.page >= win.pages}
          onClick={() => onPageChange(Math.min(win.pages, win.page + 1))}
        />
        <IconButton
          icon={ChevronsRight}
          label={t('pagination.last')}
          variant="ghost"
          disabled={win.page >= win.pages}
          onClick={() => onPageChange(win.pages)}
        />
      </div>
    </nav>
  );
}

/** No synthesized totals or last-page jump for opaque server continuations. */
export function CursorPaginationBar({
  navigation,
  ariaLabel,
  locale,
}: {
  navigation: CursorNavigation;
  ariaLabel: string;
  locale: Locale;
}) {
  if (!navigation.hasPrevious && !navigation.hasNext) return null;
  return (
    <nav
      aria-label={ariaLabel}
      className="flex flex-wrap items-center justify-end gap-2 border-t border-line px-4 py-3 text-sm text-ink3"
    >
      <IconButton
        icon={ChevronsLeft}
        label={t('pagination.first', undefined, locale)}
        variant="ghost"
        disabled={!navigation.hasPrevious}
        onClick={navigation.first}
      />
      <IconButton
        icon={ChevronLeft}
        label={t('pagination.prev', undefined, locale)}
        variant="ghost"
        disabled={!navigation.hasPrevious}
        onClick={navigation.previous}
      />
      <span className="px-2 tabular-nums text-ink">
        {t('pagination.page', { page: navigation.page }, locale)}
      </span>
      <IconButton
        icon={ChevronRight}
        label={t('pagination.next', undefined, locale)}
        variant="ghost"
        disabled={!navigation.canAdvance}
        onClick={navigation.next}
      />
    </nav>
  );
}

/** A zero-row continuation page is not an empty collection. */
export function cursorEmptyMessage(
  navigation: CursorNavigation,
  collectionEmptyMessage: string,
  locale: Locale,
): string {
  if (navigation.hasNext) return t('pagination.empty_more', undefined, locale);
  if (navigation.hasPrevious) return t('pagination.empty_page', undefined, locale);
  return collectionEmptyMessage;
}
