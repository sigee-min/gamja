import * as React from 'react';
import { RefreshCw } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { Resource } from '@/hooks/useResource';
import { formatUsageBytes, formatUsageCount, number, percent } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, UserUsageResponse } from '@/lib/types';

export interface UsageBreakdownSectionProps {
  usage: Resource<UserUsageResponse>;
  locale: Locale;
  onRefresh: () => void;
}

export function UsageBreakdownSection({
  usage,
  locale,
  onRefresh,
}: UsageBreakdownSectionProps) {
  const [usagePage, setUsagePage] = React.useState(1);
  const [usagePageSize, setUsagePageSize] = React.useState(5);

  const hasData = usage.data !== undefined;
  const spaces = usage.data?.spaces ?? [];
  const summary = usage.data?.summary ?? null;
  const totalBytes = summary?.total_logical_bytes ?? null;
  const pagedSpaces = paginateSlice(spaces, usagePage, usagePageSize);
  const subject = t('credentials.usage_breakdown', undefined, locale);

  const summaryCards = [
    {
      label: t('usage.total_logical', undefined, locale),
      value: formatUsageBytes(totalBytes, summary?.truncated),
    },
    {
      label: t('usage.buckets_logical', undefined, locale),
      value: formatUsageBytes(summary?.bucket_logical_bytes ?? null, summary?.truncated),
    },
    {
      label: t('usage.shares_logical', undefined, locale),
      value: formatUsageBytes(summary?.share_logical_bytes ?? null, summary?.truncated),
    },
    {
      label: t('usage.registry_logical', undefined, locale),
      value: formatUsageBytes(summary?.registry_logical_bytes ?? null, summary?.truncated),
    },
  ];

  return (
    <>
      {hasData && usage.error && (
        <StaleNotice
          error={usage.error}
          subject={subject}
          updatedAt={usage.updatedAt}
          onRetry={() => void usage.reload()}
          retrying={usage.refreshing}
        />
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
        {summaryCards.map((item) => (
          <Card key={item.label}>
            <CardContent className="p-4">
              <div className="text-xs font-medium text-ink3">{item.label}</div>
              <div className="mt-1 text-xl font-semibold tabular-nums">
                {item.value}
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>{subject}</CardTitle>
          <Button variant="secondary" size="sm" onClick={onRefresh} disabled={usage.refreshing} icon={RefreshCw}>
            {t('nav.refresh', undefined, locale)}
          </Button>
        </CardHeader>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('credentials.col_space', undefined, locale)}</TableHead>
              <TableHead>{t('credentials.col_kind', undefined, locale)}</TableHead>
              <TableHead>{t('credentials.col_logical_bytes', undefined, locale)}</TableHead>
              <TableHead>{t('credentials.col_items', undefined, locale)}</TableHead>
              <TableHead>{t('credentials.col_share', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedSpaces.rows.length === 0 ? (
              <TableStateRow
                colSpan={5}
                subject={subject}
                loading={hasData ? false : usage.refreshing}
                error={hasData ? null : usage.error}
                emptyMessage={t('credentials.no_spaces', undefined, locale)}
                onRetry={() => void usage.reload()}
              />
            ) : (
              pagedSpaces.rows.map((sp) => {
                const sharePct =
                  totalBytes && totalBytes > 0 && sp.logical_bytes != null
                    ? percent(sp.logical_bytes, totalBytes)
                    : null;
                return (
                  <TableRow key={`${sp.kind}-${sp.id}`}>
                    <TableCell className="font-code text-sm font-medium">
                      {sp.name || sp.id}
                    </TableCell>
                    <TableCell className="text-sm uppercase text-ink3">{sp.kind}</TableCell>
                    <TableCell className="text-sm tabular-nums">
                      {formatUsageBytes(sp.logical_bytes, sp.truncated)}
                    </TableCell>
                    <TableCell className="text-sm tabular-nums">
                      {formatUsageCount(sp.item_count, sp.truncated)}
                    </TableCell>
                    <TableCell className="text-sm tabular-nums">
                      {sharePct !== null ? `${number(sharePct, 1)}%` : '-'}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={spaces.length}
          page={pagedSpaces.window.page}
          pageSize={usagePageSize}
          onPageChange={setUsagePage}
          onPageSizeChange={setUsagePageSize}
          ariaLabel={t('credentials.usage_pagination', undefined, locale)}
        />
      </Card>
    </>
  );
}
