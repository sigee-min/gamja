import * as React from 'react';
import { Plus, RefreshCw, Trash2 } from 'lucide-react';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { IconButton } from '@/components/ui/icon-button';
import { Card } from '@/components/ui/card';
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
      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={shareFilter}
          onChange={(e) => {
            setShareFilter(e.target.value);
            setSharePage(1);
          }}
          placeholder={t('files.filter_aria', undefined, locale)}
          aria-label={t('files.filter_aria', undefined, locale)}
          className="mr-auto max-w-72"
        />
        <Button onClick={() => void onRefresh()} disabled={loadingShares} icon={RefreshCw}>
          {t('nav.refresh', undefined, locale)}
        </Button>
        {canCreateShare && (
          <Button variant="primary" onClick={() => setCreateShareOpen(true)} icon={Plus}>
            {t('user.new_share', undefined, locale)}
          </Button>
        )}
      </div>
      <Card className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('files.col_share', undefined, locale)}</TableHead>
              <TableHead>{t('userView.access', undefined, locale)}</TableHead>
              <TableHead>{t('files.col_nfs_endpoint', undefined, locale)}</TableHead>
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
                emptyMessage={t(shares.length ? 'userView.no_match_name' : 'files.empty', undefined, locale)}
                onRetry={() => void onRefresh()}
              />
            ) : (
              paged.rows.map((share) => {
                const rec = findContainer(share.name, share.id);
                const sp = findUsage(share.name, share.id);
                return (
                  <TableRow key={share.id}>
                    <TableCell className="max-w-96 font-medium">
                      <button
                        type="button"
                        onClick={() => onSelectShareId(share.id)}
                        className="text-accent underline wrap-anywhere"
                      >
                        {share.name}
                      </button>
                    </TableCell>
                    <TableCell>
                      {t(share.read_only ? 'files.read_only' : 'files.read_write', undefined, locale)}
                    </TableCell>
                    <TableCell className="text-ink2">
                      <Name>{`${share.host}:${share.port}`}</Name>
                    </TableCell>
                    <TableCell className="tabular-nums">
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
