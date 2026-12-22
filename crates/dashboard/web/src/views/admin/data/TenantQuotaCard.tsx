import { t } from '@/lib/i18n';
import { TableStateRow } from '@/components/shared/state';
import * as React from 'react';
import { Plus } from 'lucide-react';
import { saveQuota } from '@/components/admin/adminApi';
import type { TenantQuota } from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { FormField } from '@/components/shared/FormField';
import { useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ApiError } from '@/lib/api';
import { byteText, number } from '@/lib/format';

interface TenantQuotaCardProps {
  /** `undefined` until the first successful load. */
  quotas: TenantQuota[] | undefined;
  error?: Error | null;
  refreshing?: boolean;
  onRetry?: () => void;
  csrfToken: string;
  onSaved: () => Promise<void>;
}

export function TenantQuotaCard({
  quotas,
  error = null,
  refreshing = false,
  onRetry,
  csrfToken,
  onSaved,
}: TenantQuotaCardProps) {
  const { toast } = useToast();
  const [quotaPage, setQuotaPage] = React.useState(1);
  const [quotaPageSize, setQuotaPageSize] = React.useState(5);
  const [quotaSheetOpen, setQuotaSheetOpen] = React.useState(false);
  const [qTenant, setQTenant] = React.useState('');
  const [qSoftGiB, setQSoftGiB] = React.useState('50');
  const [qHardGiB, setQHardGiB] = React.useState('100');
  const [qMaxIops, setQMaxIops] = React.useState('10000');
  const [qMaxBwMBs, setQMaxBwMBs] = React.useState('500');
  const [qBusy, setQBusy] = React.useState(false);

  const pagedQuotas = paginateSlice(quotas ?? [], quotaPage, quotaPageSize);

  async function handleSaveQuota(e: React.FormEvent) {
    e.preventDefault();
    if (!qTenant.trim()) return;
    setQBusy(true);
    try {
      const gib = 1024 * 1024 * 1024;
      const mb = 1000 * 1000;
      await saveQuota(
        {
          tenant_id: qTenant.trim(),
          soft_bytes: Math.max(0, Number(qSoftGiB) || 0) * gib,
          hard_bytes: Math.max(0, Number(qHardGiB) || 0) * gib,
          max_iops: Math.max(0, Number(qMaxIops) || 0),
          max_bandwidth_bps: Math.max(0, Number(qMaxBwMBs) || 0) * mb,
          warn_at_pct: 80,
        },
        csrfToken,
      );
      toast(t('quota.toast_saved', { tenant: qTenant.trim() }), 'success');
      setQuotaSheetOpen(false);
      setQTenant('');
      await onSaved();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('quota.toast_save_failed_status', { status: err.status })
          : t('quota.toast_save_failed'),
        'error',
      );
    } finally {
      setQBusy(false);
    }
  }

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>{t('quota.title')}</CardTitle>
          <Button size="sm" variant="primary" onClick={() => setQuotaSheetOpen(true)} icon={Plus}>
            {t('quota.set')}
          </Button>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('quota.col_tenant')}</TableHead>
                <TableHead>{t('quota.col_soft_hard')}</TableHead>
                <TableHead>{t('quota.col_max_iops')}</TableHead>
                <TableHead>{t('quota.col_max_bw')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedQuotas.rows.length === 0 ? (
                <TableStateRow
                  colSpan={4}
                  subject={t('data.subject_quotas')}
                  loading={quotas === undefined && refreshing}
                  error={quotas === undefined ? error : null}
                  emptyMessage={t('empty.quotas')}
                  onRetry={onRetry}
                />
              ) : (
                pagedQuotas.rows.map((q) => (
                  <TableRow key={q.tenant_id}>
                    <TableCell className="font-code font-medium">{q.tenant_id}</TableCell>
                    <TableCell className="tabular-nums text-xs">
                      {byteText(q.soft_bytes)} / {byteText(q.hard_bytes)}
                    </TableCell>
                    <TableCell className="tabular-nums">{number(q.max_iops)}</TableCell>
                    <TableCell className="tabular-nums">
                      {byteText(q.max_bandwidth_bps, true)}/s
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={pagedQuotas.window.total}
            page={pagedQuotas.window.page}
            pageSize={quotaPageSize}
            onPageChange={setQuotaPage}
            onPageSizeChange={setQuotaPageSize}
            ariaLabel={t('quota.pagination')}
          />
        </div>
      </Card>

      <Sheet open={quotaSheetOpen} onOpenChange={setQuotaSheetOpen}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>{t('quota.sheet_title')}</SheetTitle>
            <SheetDescription>{t('quota.sheet_desc')}</SheetDescription>
          </SheetHeader>
          <form onSubmit={handleSaveQuota} className="flex flex-1 flex-col overflow-hidden">
            <SheetBody className="space-y-4">
              <FormField label={t('quota.tenant_id')}>
                {({ id }) => (
                  <Input
                    id={id}
                    required
                    value={qTenant}
                    onChange={(e) => setQTenant(e.target.value)}
                    placeholder="acme-prod"
                    className="font-code"
                  />
                )}
              </FormField>
              <div className="grid grid-cols-2 gap-3">
                <FormField label={t('quota.soft_limit')}>
                  {({ id }) => (
                    <Input
                      id={id}
                      type="number"
                      min={0}
                      value={qSoftGiB}
                      onChange={(e) => setQSoftGiB(e.target.value)}
                      className="font-code tabular-nums"
                    />
                  )}
                </FormField>
                <FormField label={t('quota.hard_limit')}>
                  {({ id }) => (
                    <Input
                      id={id}
                      type="number"
                      min={0}
                      value={qHardGiB}
                      onChange={(e) => setQHardGiB(e.target.value)}
                      className="font-code tabular-nums"
                    />
                  )}
                </FormField>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <FormField label={t('quota.col_max_iops')}>
                  {({ id }) => (
                    <Input
                      id={id}
                      type="number"
                      min={0}
                      value={qMaxIops}
                      onChange={(e) => setQMaxIops(e.target.value)}
                      className="font-code tabular-nums"
                    />
                  )}
                </FormField>
                <FormField label={t('quota.max_bw_mbs')}>
                  {({ id }) => (
                    <Input
                      id={id}
                      type="number"
                      min={0}
                      value={qMaxBwMBs}
                      onChange={(e) => setQMaxBwMBs(e.target.value)}
                      className="font-code tabular-nums"
                    />
                  )}
                </FormField>
              </div>
            </SheetBody>
            <SheetFooter>
              <Button type="button" variant="ghost" onClick={() => setQuotaSheetOpen(false)}>
                {t('op.cancel')}
              </Button>
              <Button type="submit" variant="primary" loading={qBusy}>
                {t('quota.save')}
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>
    </>
  );
}
