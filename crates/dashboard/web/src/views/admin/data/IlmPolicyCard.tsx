import { t } from '@/lib/i18n';
import { TableStateRow } from '@/components/shared/state';
import * as React from 'react';
import { Plus } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { saveIlmPolicy } from '@/components/admin/adminApi';
import type { IlmPolicy } from '@/components/admin/types';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { FormField } from '@/components/shared/FormField';
import { useToast } from '@/components/shared/notifications';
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

interface IlmPolicyCardProps {
  /** `undefined` until the first successful load. */
  ilmPolicies: IlmPolicy[] | undefined;
  error?: Error | null;
  refreshing?: boolean;
  onRetry?: () => void;
  csrfToken: string;
  onSaved: () => Promise<void>;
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

  const pagedIlm = paginateSlice(ilmPolicies ?? [], ilmPage, ilmPageSize);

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
      toast(t('ilm.toast_saved', { id: ilmPolicyId.trim() }), 'success');
      setIlmSheetOpen(false);
      setIlmPolicyId('');
      setIlmDataset('');
      await onSaved();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('ilm.toast_save_failed_status', { status: err.status })
          : t('ilm.toast_save_failed'),
        'error',
      );
    } finally {
      setIlmBusy(false);
    }
  }

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>{t('ilm.title')}</CardTitle>
          <Button size="sm" variant="primary" onClick={() => setIlmSheetOpen(true)} icon={Plus}>
            {t('ilm.add')}
          </Button>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('ilm.col_policy')}</TableHead>
                <TableHead>{t('schedules.dataset')}</TableHead>
                <TableHead>{t('ilm.col_rules')}</TableHead>
                <TableHead>{t('common.status')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedIlm.rows.length === 0 ? (
                <TableStateRow
                  colSpan={4}
                  subject={t('data.subject_ilm')}
                  loading={ilmPolicies === undefined && refreshing}
                  error={ilmPolicies === undefined ? error : null}
                  emptyMessage={t('empty.ilm')}
                  onRetry={onRetry}
                />
              ) : (
                pagedIlm.rows.map((pol) => {
                  const rules = pol.rules ?? [];
                  const firstRule = pol.rules?.[0];
                  const actionLabel =
                    firstRule?.action?.action === 'transition_cold'
                      ? `TransitionCold (${firstRule.action.after_days}d)`
                      : firstRule?.action
                        ? `Expire (${firstRule.action.after_days}d)`
                        : '-';
                  return (
                    <TableRow key={pol.policy_id}>
                      <TableCell className="font-code font-medium">{pol.policy_id}</TableCell>
                      <TableCell className="font-code text-sm">{pol.dataset}</TableCell>
                      <TableCell className="tabular-nums text-sm">
                        {actionLabel} ({rules.length})
                      </TableCell>
                      <TableCell>
                        <StatusLabel
                          state={rules.some((r) => r.enabled) ? 'enabled' : 'disabled'}
                        />
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={pagedIlm.window.total}
            page={pagedIlm.window.page}
            pageSize={ilmPageSize}
            onPageChange={setIlmPage}
            onPageSizeChange={setIlmPageSize}
            ariaLabel={t('ilm.pagination')}
          />
        </div>
      </Card>

      <Sheet open={ilmSheetOpen} onOpenChange={setIlmSheetOpen}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>{t('ilm.add')}</SheetTitle>
            <SheetDescription>{t('ilm.add_desc')}</SheetDescription>
          </SheetHeader>
          <form onSubmit={handleSaveIlm} className="flex flex-1 flex-col overflow-hidden">
            <SheetBody className="space-y-4">
              <FormField label={t('ilm.policy_id')}>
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
              <FormField label={t('ilm.dataset_bucket')}>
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
              <FormField label={t('ilm.prefix')}>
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
                <FormField label={t('common.action')}>
                  {(control) => (
                    <Select
                      value={ilmAction}
                      onValueChange={(v) => setIlmAction(v as 'transition_cold' | 'expire')}
                    >
                      <SelectTrigger {...control}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="transition_cold">TransitionCold</SelectItem>
                        <SelectItem value="expire">Expire</SelectItem>
                      </SelectContent>
                    </Select>
                  )}
                </FormField>
                <FormField label={t('ilm.after_days')}>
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
            </SheetBody>
            <SheetFooter>
              <Button type="button" variant="ghost" onClick={() => setIlmSheetOpen(false)}>
                {t('op.cancel')}
              </Button>
              <Button type="submit" variant="primary" loading={ilmBusy}>
                {t('ilm.save')}
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>
    </>
  );
}
