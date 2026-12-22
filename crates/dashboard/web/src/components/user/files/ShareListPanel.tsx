import * as React from 'react';
import { ChevronRight, FolderOpen, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { IconButton } from '@/components/ui/icon-button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { formatUsageBytes } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ContainerRecord, Locale, ShareInfo, UserUsageResponse } from '@/lib/types';
import { useStorageInventoryLookup } from '../useStorageInventoryLookup';
import { ShareActionDialogs } from './ShareActionDialogs';

export interface ShareListPanelProps {
  shares: ShareInfo[];
  containers: ContainerRecord[];
  canCreateShare: boolean;
  usage: UserUsageResponse | null;
  loadingShares: boolean;
  sharesError: Error | null;
  sharesUpdatedAt: number | null;
  usageError: Error | null;
  csrfToken: string;
  locale: Locale;
  onSelectShareId: (shareId: string) => void;
  onRefresh: () => Promise<void>;
}

export function ShareListPanel({
  shares,
  containers,
  canCreateShare,
  usage,
  loadingShares,
  sharesError,
  sharesUpdatedAt,
  usageError,
  csrfToken,
  locale,
  onSelectShareId,
  onRefresh,
}: ShareListPanelProps) {
  const [shareFilter, setShareFilter] = React.useState('');
  const [sharePage, setSharePage] = React.useState(1);
  const [sharePageSize, setSharePageSize] = React.useState(10);
  const [createShareOpen, setCreateShareOpen] = React.useState(false);
  const [deleteShareTarget, setDeleteShareTarget] = React.useState<ContainerRecord | null>(null);

  const findContainer = useStorageInventoryLookup(containers, 'share');
  const findUsage = useStorageInventoryLookup(usage?.spaces, 'share');
  const filtered = React.useMemo(() => {
    const query = shareFilter.trim().toLowerCase();
    return query
      ? shares.filter((s) => `${s.name ?? ''} ${s.host ?? ''}`.toLowerCase().includes(query))
      : shares;
  }, [shares, shareFilter]);
  const paged = paginateSlice(filtered, sharePage, sharePageSize);

  return (
    <>
      {shares.length > 0 && sharesError && (
        <StaleNotice
          error={sharesError}
          subject={t('files.shares_subject', undefined, locale)}
          updatedAt={sharesUpdatedAt}
          onRetry={() => void onRefresh()}
          retrying={loadingShares}
        />
      )}
      {usageError && !sharesError && (
        <StaleNotice
          error={usageError}
          subject={t('files.usage_subject', undefined, locale)}
          updatedAt={null}
          onRetry={() => void onRefresh()}
          retrying={loadingShares}
        />
      )}
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('user.shares', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink3" />
              <Input
                value={shareFilter}
                onChange={(e) => {
                  setShareFilter(e.target.value);
                  setSharePage(1);
                }}
                placeholder={t('filter.search', undefined, locale)}
                aria-label={t('files.filter_aria', undefined, locale)}
                className="pl-8 text-sm"
              />
            </div>
            {canCreateShare && (
              <Button
                variant="primary"
                size="sm"
                onClick={() => setCreateShareOpen(true)}
                icon={Plus}
              >
                {t('user.new_share', undefined, locale)}
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void onRefresh()}
              disabled={loadingShares}
              icon={RefreshCw}
            >
              {t('nav.refresh', undefined, locale)}
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('files.col_share', undefined, locale)}</TableHead>
              <TableHead>{t('files.col_nfs_endpoint', undefined, locale)}</TableHead>
              <TableHead>{t('files.mode', undefined, locale)}</TableHead>
              <TableHead>{t('files.col_usage', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableStateRow
                colSpan={5}
                subject={t('files.shares_subject', undefined, locale)}
                loading={loadingShares}
                error={shares.length === 0 ? sharesError : null}
                emptyMessage={t('files.empty', undefined, locale)}
                onRetry={() => void onRefresh()}
              />
            ) : (
              paged.rows.map((share) => {
                const rec = findContainer(share.name, share.id);
                const sp = findUsage(share.name, share.id);
                return (
                  <TableRow key={share.id}>
                    <TableCell>
                      <button
                        type="button"
                        onClick={() => onSelectShareId(share.id)}
                        className="inline-flex items-center gap-2 text-sm font-medium text-ink hover:underline"
                      >
                        <FolderOpen className="h-3.5 w-3.5 text-ink3" />
                        <span>{share.name}</span>
                        <ChevronRight className="h-3.5 w-3.5 text-ink3" />
                      </button>
                    </TableCell>
                    <TableCell className="font-code text-sm text-ink3">
                      {share.host}:{share.port}
                    </TableCell>
                    <TableCell>
                      <span className="text-sm text-ink2">
                        {share.read_only
                          ? t('files.read_only', undefined, locale)
                          : t('files.read_write', undefined, locale)}
                      </span>
                    </TableCell>
                    <TableCell className="text-sm tabular-nums">
                      {formatUsageBytes(sp?.logical_bytes ?? null, sp?.truncated)}
                    </TableCell>
                    <TableCell className="text-right">
                      {rec?.can_delete && (
                        <IconButton
                          icon={Trash2}
                          label={t('user.delete', undefined, locale)}
                          aria-label={t('files.delete_share_aria', { name: share.name }, locale)}
                          onClick={() => setDeleteShareTarget(rec)}
                          className="hover:bg-bad-soft hover:text-bad"
                        />
                      )}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={sharePageSize}
          onPageChange={setSharePage}
          onPageSizeChange={setSharePageSize}
          ariaLabel={t('files.shares_pagination', undefined, locale)}
        />
      </Card>

      <ShareActionDialogs
        createOpen={createShareOpen}
        onCreateOpenChange={setCreateShareOpen}
        deleteTarget={deleteShareTarget}
        onDeleteTargetChange={setDeleteShareTarget}
        csrfToken={csrfToken}
        locale={locale}
        onRefresh={onRefresh}
      />
    </>
  );
}
