import * as React from 'react';
import { saveQuota } from '@/components/admin/adminApi';
import type { TenantQuota } from '@/components/admin/types';
import { FormField } from '@/components/shared/FormField';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableStateRow } from '@/components/shared/state';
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
import { t } from '@/lib/i18n';

const GIB = 1024 ** 3;
const MB = 1000 ** 2;
const WARN_AT_PCT = 80;
const NEW_QUOTA = { tenant: '', soft: '50', hard: '100', iops: '10000', bandwidth: '500' };
const LIMIT_FIELDS = ['soft', 'hard', 'iops', 'bandwidth'] as const;

/** The server reads a limit of 0 as "no limit". */
function limitText(value: number, text: (value: number) => string): string {
  return value > 0 ? text(value) : t('adminDataView.quota.no_limit');
}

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
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const [open, setOpen] = React.useState(false);
  const [form, setForm] = React.useState(NEW_QUOTA);
  const [busy, setBusy] = React.useState(false);

  const paged = paginateSlice(quotas ?? [], page, pageSize);
  const tenant = form.tenant.trim();
  const existing = quotas?.find((quota) => quota.tenant_id === tenant);

  function openForm(quota?: TenantQuota) {
    setForm(
      quota
        ? {
            tenant: quota.tenant_id,
            soft: String(quota.soft_bytes / GIB),
            hard: String(quota.hard_bytes / GIB),
            iops: String(quota.max_iops),
            bandwidth: String(quota.max_bandwidth_bps / MB),
          }
        : NEW_QUOTA,
    );
    setOpen(true);
  }

  async function handleSave(event: React.FormEvent) {
    event.preventDefault();
    if (!tenant) return;
    const limit = (raw: string, unit = 1) => Math.round(Math.max(0, Number(raw) || 0) * unit);
    setBusy(true);
    try {
      await saveQuota(
        {
          tenant_id: tenant,
          soft_bytes: limit(form.soft, GIB),
          hard_bytes: limit(form.hard, GIB),
          max_iops: limit(form.iops),
          max_bandwidth_bps: limit(form.bandwidth, MB),
          warn_at_pct: existing?.warn_at_pct ?? WARN_AT_PCT,
        },
        csrfToken,
      );
      toast(t('adminDataView.quota.saved', { tenant }), 'success');
      setOpen(false);
      await onSaved();
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('adminDataView.quota.save_failed_status', { status: err.status })
          : t('adminDataView.quota.save_failed'),
        err,
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>{t('adminDataView.quota.title')}</CardTitle>
          <Button size="sm" onClick={() => openForm()}>
            {t('adminDataView.quota.set')}
          </Button>
        </CardHeader>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('adminDataView.quota.col_tenant')}</TableHead>
              <TableHead className="text-right">{t('adminDataView.quota.col_hard')}</TableHead>
              <TableHead className="text-right">{t('adminDataView.quota.col_soft')}</TableHead>
              <TableHead className="text-right">{t('adminDataView.quota.col_iops')}</TableHead>
              <TableHead className="text-right">{t('adminDataView.quota.col_bandwidth')}</TableHead>
              <TableHead className="text-right">{t('common.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableStateRow
                colSpan={6}
                subject={t('adminDataView.quota.subject')}
                loading={quotas === undefined && refreshing}
                error={quotas === undefined ? error : null}
                emptyMessage={t('adminDataView.quota.empty')}
                onRetry={onRetry}
              />
            ) : (
              paged.rows.map((quota) => (
                <TableRow key={quota.tenant_id}>
                  <TableCell className="font-semibold">
                    <Name row>{quota.tenant_id}</Name>
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {limitText(quota.hard_bytes, byteText)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {limitText(quota.soft_bytes, byteText)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {limitText(quota.max_iops, number)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {limitText(quota.max_bandwidth_bps, (value) => `${byteText(value, true)}/s`)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => openForm(quota)}
                      aria-label={t('adminDataView.quota.change_label', {
                        tenant: quota.tenant_id,
                      })}
                    >
                      {t('adminDataView.quota.change')}
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={paged.window.total}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('adminDataView.quota.pages')}
        />
      </Card>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>{t('adminDataView.quota.form_title')}</SheetTitle>
            <SheetDescription>
              {t('adminDataView.quota.form_desc', { pct: existing?.warn_at_pct || WARN_AT_PCT })}
            </SheetDescription>
          </SheetHeader>
          <form onSubmit={handleSave} className="flex flex-1 flex-col overflow-hidden">
            <SheetBody className="space-y-4">
              <FormField label={t('adminDataView.quota.tenant_id')}>
                {({ id }) => (
                  <Input
                    id={id}
                    required
                    value={form.tenant}
                    onChange={(event) => setForm({ ...form, tenant: event.target.value })}
                    placeholder="acme-prod"
                    className="font-code"
                  />
                )}
              </FormField>
              {existing && (
                <p role="status" className="text-sm font-medium text-warn">
                  {t('adminDataView.quota.replaces', { tenant })}
                </p>
              )}
              <div className="grid grid-cols-2 items-end gap-3">
                {LIMIT_FIELDS.map((field) => (
                  <FormField key={field} label={t(`adminDataView.quota.${field}`)}>
                    {({ id }) => (
                      <Input
                        id={id}
                        type="number"
                        step="any"
                        min={0}
                        max={field === 'soft' ? form.hard : undefined}
                        value={form[field]}
                        onChange={(event) => setForm({ ...form, [field]: event.target.value })}
                        className="tabular-nums"
                      />
                    )}
                  </FormField>
                ))}
              </div>
            </SheetBody>
            <SheetFooter>
              <Button variant="ghost" onClick={() => setOpen(false)}>
                {t('op.cancel')}
              </Button>
              <Button type="submit" variant="primary" loading={busy}>
                {t('adminDataView.quota.save')}
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>
    </>
  );
}
