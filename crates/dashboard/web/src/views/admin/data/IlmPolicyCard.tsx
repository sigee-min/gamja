import * as React from 'react';
import { Snowflake, Trash2 } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { saveIlmPolicy } from '@/components/admin/adminApi';
import type { IlmPolicy, IlmRule } from '@/components/admin/types';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { FormField } from '@/components/shared/FormField';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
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
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';

interface IlmPolicyCardProps {
  /** `undefined` until the first successful load. */
  ilmPolicies: IlmPolicy[] | undefined;
  error?: Error | null;
  refreshing?: boolean;
  onRetry?: () => void;
  csrfToken: string;
  onSaved: () => Promise<void>;
}

/** One row for each rule. Rules that delete data come first. */
function ruleRows(policies: readonly IlmPolicy[]) {
  const deletes = (rule?: IlmRule) => rule?.action.action === 'expire';
  return policies
    .flatMap((policy): { policy: IlmPolicy; rule?: IlmRule }[] =>
      policy.rules?.length ? policy.rules.map((rule) => ({ policy, rule })) : [{ policy }],
    )
    .sort((a, b) => Number(deletes(b.rule)) - Number(deletes(a.rule)));
}

function objectsText(dataset: string, prefix = ''): string {
  return prefix ? `${dataset}/${prefix}` : t('adminDataView.ilm.whole_bucket', { dataset });
}

export function IlmPolicyCard({
  ilmPolicies,
  error = null,
  refreshing = false,
  onRetry,
  csrfToken,
  onSaved,
}: IlmPolicyCardProps) {
  const { toast } = useToast();
  const [ilmPage, setIlmPage] = React.useState(1);
  const [ilmPageSize, setIlmPageSize] = React.useState(5);
  const [ilmSheetOpen, setIlmSheetOpen] = React.useState(false);
  const [ilmPolicyId, setIlmPolicyId] = React.useState('');
  const [ilmDataset, setIlmDataset] = React.useState('');
  const [ilmPrefix, setIlmPrefix] = React.useState('logs/');
  const [ilmAction, setIlmAction] = React.useState<'transition_cold' | 'expire'>('transition_cold');
  const [ilmDays, setIlmDays] = React.useState('30');
  const [ilmBusy, setIlmBusy] = React.useState(false);

  const rows = React.useMemo(() => ruleRows(ilmPolicies ?? []), [ilmPolicies]);
  const pagedIlm = paginateSlice(rows, ilmPage, ilmPageSize);

  async function handleSaveIlm(e: React.FormEvent) {
    e.preventDefault();
    if (!ilmPolicyId.trim() || !ilmDataset.trim()) return;
    setIlmBusy(true);
    try {
      const days = Math.max(1, Number(ilmDays) || 30);
      await saveIlmPolicy(
        {
          policy_id: ilmPolicyId.trim(),
          dataset: ilmDataset.trim(),
          updated_at_ms: Date.now(),
          rules: [
            {
              id: `${ilmPolicyId.trim()}-rule-1`,
              prefix: ilmPrefix.trim(),
              enabled: true,
              action:
                ilmAction === 'transition_cold'
                  ? { action: 'transition_cold', after_days: days }
                  : { action: 'expire', after_days: days },
            },
          ],
        },
        csrfToken,
      );
      toast(t('adminDataView.ilm.saved', { id: ilmPolicyId.trim() }), 'success');
      setIlmSheetOpen(false);
      setIlmPolicyId('');
      setIlmDataset('');
      await onSaved();
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('adminDataView.ilm.save_failed_status', { status: err.status })
          : t('adminDataView.ilm.save_failed'),
        err,
      );
    } finally {
      setIlmBusy(false);
    }
  }

  const existing = ilmPolicies?.find((policy) => policy.policy_id === ilmPolicyId.trim());
  const deletes = ilmAction === 'expire';

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>{t('adminDataView.ilm.title')}</CardTitle>
          <Button size="sm" onClick={() => setIlmSheetOpen(true)}>
            {t('adminDataView.ilm.add')}
          </Button>
        </CardHeader>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('adminDataView.ilm.col_objects')}</TableHead>
              <TableHead>{t('adminDataView.ilm.col_effect')}</TableHead>
              <TableHead>{t('adminDataView.ilm.col_policy')}</TableHead>
              <TableHead>{t('common.status')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedIlm.rows.length === 0 ? (
              <TableStateRow
                colSpan={4}
                subject={t('adminDataView.ilm.subject')}
                loading={ilmPolicies === undefined && refreshing}
                error={ilmPolicies === undefined ? error : null}
                emptyMessage={t('adminDataView.ilm.empty')}
                onRetry={onRetry}
              />
            ) : (
              pagedIlm.rows.map(({ policy, rule }) => (
                <TableRow key={`${policy.policy_id}/${rule?.id ?? ''}`}>
                  <TableCell className="font-semibold">
                    <Name row>{objectsText(policy.dataset, rule?.prefix)}</Name>
                  </TableCell>
                  <TableCell>
                    {rule ? (
                      <span className="inline-flex items-start gap-2">
                        {rule.action.action === 'expire' ? (
                          <Trash2 aria-hidden className="mt-0.5 h-4 w-4 text-ink" />
                        ) : (
                          <Snowflake aria-hidden className="mt-0.5 h-4 w-4 text-ink3" />
                        )}
                        {t(`adminDataView.ilm.effect_${rule.action.action}`, {
                          days: rule.action.after_days,
                        })}
                      </span>
                    ) : (
                      t('adminDataView.ilm.no_rules')
                    )}
                  </TableCell>
                  <TableCell>
                    <Name>{policy.policy_id}</Name>
                  </TableCell>
                  <TableCell>
                    <StatusLabel state={rule?.enabled ? 'enabled' : 'disabled'} />
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={pagedIlm.window.total}
          page={pagedIlm.window.page}
          pageSize={ilmPageSize}
          onPageChange={setIlmPage}
          onPageSizeChange={setIlmPageSize}
          ariaLabel={t('adminDataView.ilm.pages')}
        />
      </Card>

      <Sheet open={ilmSheetOpen} onOpenChange={setIlmSheetOpen}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>{t('adminDataView.ilm.add')}</SheetTitle>
            <SheetDescription>{t('adminDataView.ilm.form_desc')}</SheetDescription>
          </SheetHeader>
          <form onSubmit={handleSaveIlm} className="flex flex-1 flex-col overflow-hidden">
            <SheetBody className="space-y-4">
              <FormField label={t('adminDataView.ilm.policy_id')}>
                {({ id }) => (
                  <Input
                    id={id}
                    required
                    value={ilmPolicyId}
                    onChange={(e) => setIlmPolicyId(e.target.value)}
                    placeholder="logs-cold-tier"
                    className="font-code"
                  />
                )}
              </FormField>
              <FormField label={t('adminDataView.ilm.dataset')}>
                {({ id }) => (
                  <Input
                    id={id}
                    required
                    value={ilmDataset}
                    onChange={(e) => setIlmDataset(e.target.value)}
                    placeholder="telemetry-bucket"
                    className="font-code"
                  />
                )}
              </FormField>
              <FormField label={t('adminDataView.ilm.prefix')}>
                {({ id }) => (
                  <Input
                    id={id}
                    value={ilmPrefix}
                    onChange={(e) => setIlmPrefix(e.target.value)}
                    placeholder="logs/"
                    className="font-code"
                  />
                )}
              </FormField>
              <div className="grid grid-cols-2 gap-3">
                <FormField label={t('adminDataView.ilm.action')}>
                  {(control) => (
                    <Select
                      value={ilmAction}
                      onValueChange={(v) => setIlmAction(v as 'transition_cold' | 'expire')}
                    >
                      <SelectTrigger {...control}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="transition_cold">
                          {t('adminDataView.ilm.move')}
                        </SelectItem>
                        <SelectItem value="expire">{t('adminDataView.ilm.delete')}</SelectItem>
                      </SelectContent>
                    </Select>
                  )}
                </FormField>
                <FormField label={t('adminDataView.ilm.days')}>
                  {({ id }) => (
                    <Input
                      id={id}
                      type="number"
                      min={1}
                      value={ilmDays}
                      onChange={(e) => setIlmDays(e.target.value)}
                      className="font-code tabular-nums"
                    />
                  )}
                </FormField>
              </div>
              <p
                role="status"
                className={cn(
                  'rounded-lg border px-3 py-2 text-sm',
                  deletes ? 'border-bad bg-bad-soft text-ink' : 'bg-sunk text-ink2',
                )}
              >
                {t(`adminDataView.ilm.preview_${ilmAction}`, {
                  where: objectsText(ilmDataset.trim() || '…', ilmPrefix.trim()),
                  days: Math.max(1, Number(ilmDays) || 30),
                })}
              </p>
              {existing && (
                <p role="status" className="text-sm font-semibold text-warn">
                  {t('adminDataView.ilm.replaces', {
                    id: existing.policy_id,
                    n: existing.rules.length,
                  })}
                </p>
              )}
            </SheetBody>
            <SheetFooter>
              <Button type="button" variant="ghost" onClick={() => setIlmSheetOpen(false)}>
                {t('op.cancel')}
              </Button>
              <Button type="submit" variant={deletes ? 'danger' : 'primary'} loading={ilmBusy}>
                {t('adminDataView.ilm.save')}
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>
    </>
  );
}
