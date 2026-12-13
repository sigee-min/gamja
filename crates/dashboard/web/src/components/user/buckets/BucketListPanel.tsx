import { RowActions } from '@/components/shared/RowActions';
import * as React from 'react';
import { ChevronRight, HardDrive, Layers, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { toastFailure, useToast } from '@/components/shared/notifications';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, containerCommand } from '@/lib/api';
import { formatUsageBytes, formatUsageCount, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ContainerRecord, Locale, UserUsageResponse } from '@/lib/types';
import { useStorageInventoryLookup } from '../useStorageInventoryLookup';

export interface BucketListPanelProps {
  buckets: string[];
  containers: ContainerRecord[];
  canCreateBucket: boolean;
  s3Endpoint: string | null;
  usage: UserUsageResponse | null;
  loadingBuckets: boolean;
  bucketsError: Error | null;
  bucketsUpdatedAt: number | null;
  usageError: Error | null;
  csrfToken: string;
  locale: Locale;
  onSelectBucket: (bucket: string) => void;
  onMountBucket: (bucket: string) => void;
  onRefresh: () => Promise<void>;
}

export function BucketListPanel({
  buckets,
  containers,
  canCreateBucket,
  s3Endpoint,
  usage,
  loadingBuckets,
  bucketsError,
  bucketsUpdatedAt,
  usageError,
  csrfToken,
  locale,
  onSelectBucket,
  onMountBucket,
  onRefresh,
}: BucketListPanelProps) {
  const { toast } = useToast();
  const [bucketFilter, setBucketFilter] = React.useState('');
  const [bucketPage, setBucketPage] = React.useState(1);
  const [bucketPageSize, setBucketPageSize] = React.useState(10);

  const [createBucketOpen, setCreateBucketOpen] = React.useState(false);
  const [newBucketName, setNewBucketName] = React.useState('');
  const createBucketAction = useAsyncAction({
    mapError: (err) => {
      if (err instanceof ApiError && err.status === 409)
        return t('buckets.exists', undefined, locale);
      if (err instanceof ApiError && err.status === 403) {
        return t('buckets.name_denied', undefined, locale);
      }
      return t('buckets.name_invalid', undefined, locale);
    },
  });
  const deleteBucketAction = useAsyncAction();
  const bucketBusy = createBucketAction.loading || deleteBucketAction.loading;
  const bucketError = createBucketAction.error;
  const [deleteBucketTarget, setDeleteBucketTarget] = React.useState<ContainerRecord | null>(null);

  async function handleCreateBucket(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = newBucketName.trim();
    if (!trimmed || bucketBusy) return;
    await createBucketAction.run(async () => {
      await containerCommand({ operation: 'create', kind: 'bucket', name: trimmed }, csrfToken);
      setCreateBucketOpen(false);
      setNewBucketName('');
      toast(t('buckets.created', { name: trimmed }, locale), 'success');
      await onRefresh();
    });
  }

  async function handleDeleteBucket() {
    if (!deleteBucketTarget || bucketBusy) return;
    const target = deleteBucketTarget;
    await deleteBucketAction.run(
      async () => {
        await containerCommand(
          {
            operation: 'delete',
            kind: 'bucket',
            name: target.name,
            revision: target.revision,
          },
          csrfToken,
        );
        toast(t('buckets.deleted', { name: target.name }, locale), 'success');
        setDeleteBucketTarget(null);
        await onRefresh();
      },
      {
        onError: (err) => {
          if (err instanceof ApiError && err.status === 409) {
            toastFailure(toast, t('buckets.not_empty', undefined, locale), err);
          } else {
            toastFailure(toast, t('buckets.delete_failed', undefined, locale), err);
          }
        },
      },
    );
  }

  const findContainer = useStorageInventoryLookup(containers, 'bucket');
  const findUsage = useStorageInventoryLookup(usage?.spaces, 'bucket');
  const filteredBuckets = React.useMemo(() => {
    const query = bucketFilter.trim().toLowerCase();
    return query ? buckets.filter((b) => (b ?? '').toLowerCase().includes(query)) : buckets;
  }, [buckets, bucketFilter]);
  const pagedBuckets = paginateSlice(filteredBuckets, bucketPage, bucketPageSize);
  const summary = usage?.summary;

  return (
    <>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="text-2xs font-medium text-muted">
              {t('user.buckets', undefined, locale)}
            </div>
            <div className="mt-1 text-xl font-semibold tabular-nums">{number(buckets.length)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-2xs font-medium text-muted">
              {t('usage.buckets_logical', undefined, locale)}
            </div>
            <div className="mt-1 text-xl font-semibold tabular-nums">
              {formatUsageBytes(summary?.bucket_logical_bytes ?? null, summary?.truncated)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-2xs font-medium text-muted">
              {t('buckets.s3_endpoint', undefined, locale)}
            </div>
            <div className="mt-1 truncate font-code text-xs font-medium text-ink">
              {s3Endpoint || '-'}
            </div>
          </CardContent>
        </Card>
      </div>

      {buckets.length > 0 && bucketsError && (
        <StaleNotice
          error={bucketsError}
          subject={t('user.buckets', undefined, locale)}
          updatedAt={bucketsUpdatedAt}
          onRetry={() => void onRefresh()}
          retrying={loadingBuckets}
        />
      )}
      {usageError && !bucketsError && (
        <StaleNotice
          error={usageError}
          subject={t('buckets.usage_subject', undefined, locale)}
          updatedAt={null}
          onRetry={() => void onRefresh()}
          retrying={loadingBuckets}
        />
      )}

      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('user.buckets', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <Input
                value={bucketFilter}
                onChange={(e) => {
                  setBucketFilter(e.target.value);
                  setBucketPage(1);
                }}
                placeholder={t('filter.search', undefined, locale)}
                aria-label={t('buckets.filter_aria', undefined, locale)}
                className="pl-8 text-xs"
              />
            </div>
            {canCreateBucket && (
              <Button
                variant="primary"
                size="sm"
                onClick={() => setCreateBucketOpen(true)}
                icon={Plus}
              >
                {t('user.new_bucket', undefined, locale)}
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void onRefresh()}
              disabled={loadingBuckets}
              icon={RefreshCw}
            >
              {t('nav.refresh', undefined, locale)}
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('buckets.col_bucket', undefined, locale)}</TableHead>
              <TableHead>{t('user.col_logical_usage', undefined, locale)}</TableHead>
              <TableHead>{t('user.objects', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedBuckets.rows.length === 0 ? (
              <TableStateRow
                colSpan={4}
                subject={t('user.buckets', undefined, locale)}
                loading={loadingBuckets}
                error={buckets.length === 0 ? bucketsError : null}
                emptyMessage={t('buckets.empty', undefined, locale)}
                onRetry={() => void onRefresh()}
              />
            ) : (
              pagedBuckets.rows.map((name) => {
                const rec = findContainer(name);
                const sp = findUsage(name);
                return (
                  <TableRow key={name}>
                    <TableCell>
                      <button
                        type="button"
                        onClick={() => onSelectBucket(name)}
                        className="inline-flex items-center gap-2 font-code text-xs font-medium text-ink hover:underline"
                      >
                        <HardDrive className="h-3.5 w-3.5 text-muted" />
                        <span>{name}</span>
                        <ChevronRight className="h-3.5 w-3.5 text-muted" />
                      </button>
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {formatUsageBytes(sp?.logical_bytes ?? null, sp?.truncated)}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {formatUsageCount(sp?.item_count ?? null, sp?.truncated)}
                    </TableCell>
                    <TableCell className="text-right">
                      <RowActions
                        rowLabel={name}
                        inline={[
                          {
                            label: t('projections.mount_action', undefined, locale),
                            ariaLabel: t('buckets.mount_aria', { name }, locale),
                            icon: Layers,
                            onClick: () => onMountBucket(name),
                          },
                        ]}
                        menu={
                          rec?.can_delete
                            ? [
                                {
                                  label: t('user.delete', undefined, locale),
                                  ariaLabel: t('buckets.delete_aria', { name }, locale),
                                  icon: Trash2,
                                  danger: true,
                                  onClick: () => setDeleteBucketTarget(rec),
                                },
                              ]
                            : []
                        }
                      />
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <PaginationBar
          total={filteredBuckets.length}
          page={pagedBuckets.window.page}
          pageSize={bucketPageSize}
          onPageChange={setBucketPage}
          onPageSizeChange={setBucketPageSize}
          ariaLabel={t('buckets.pagination', undefined, locale)}
        />
      </Card>

      <Dialog open={createBucketOpen} onOpenChange={setCreateBucketOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_bucket', undefined, locale)}</DialogTitle>
            <DialogDescription>{t('buckets.create_desc', undefined, locale)}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateBucket} className="space-y-3">
            <Input
              value={newBucketName}
              onChange={(e) => setNewBucketName(e.target.value)}
              placeholder="project-data"
              minLength={3}
              maxLength={63}
              required
              autoComplete="off"
            />
            {bucketError && (
              <div className="rounded-md border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong">
                {bucketError}
              </div>
            )}
            <DialogFooter>
              <Button variant="secondary" onClick={() => setCreateBucketOpen(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button
                type="submit"
                variant="primary"
                disabled={bucketBusy || !newBucketName.trim()}
              >
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={Boolean(deleteBucketTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteBucketTarget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('buckets.delete_title', undefined, locale)}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('buckets.delete_confirm', { name: deleteBucketTarget?.name ?? '' }, locale)}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteBucket()}>
              {t('user.delete', undefined, locale)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
