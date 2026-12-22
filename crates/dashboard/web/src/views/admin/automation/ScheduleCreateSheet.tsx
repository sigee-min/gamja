import * as React from 'react';
import { saveBackupSchedule } from '@/components/admin/adminApi';
import { spanText } from '@/components/admin/shield/PlainValues';
import { FormField } from '@/components/shared/FormField';
import { useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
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
import { ApiError } from '@/lib/api';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';

export interface ScheduleCreateSheetProps {
  open: boolean;
  /** Saving under one of these IDs replaces that schedule. */
  takenIds?: string[];
  onOpenChange: (open: boolean) => void;
  csrfToken: string;
  onSaved: () => Promise<void>;
}

export function ScheduleCreateSheet({
  open,
  takenIds = [],
  onOpenChange,
  csrfToken,
  onSaved,
}: ScheduleCreateSheetProps) {
  const { toast } = useToast();
  const [schedId, setSchedId] = React.useState('');
  const [schedDataset, setSchedDataset] = React.useState('');
  const [schedIntervalSecs, setSchedIntervalSecs] = React.useState('3600');
  const [schedKeepLast, setSchedKeepLast] = React.useState('24');
  const [schedMaxAgeSecs, setSchedMaxAgeSecs] = React.useState('604800');
  const [busy, setBusy] = React.useState(false);
  const intervalSecs = Math.max(60, Number(schedIntervalSecs) || 3600);
  const keepLast = Math.max(1, Number(schedKeepLast) || 24);
  const maxAgeSecs = Math.max(60, Number(schedMaxAgeSecs) || 604800);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!schedId.trim() || !schedDataset.trim()) return;
    setBusy(true);
    try {
      await saveBackupSchedule(
        {
          schedule_id: schedId.trim(),
          dataset: schedDataset.trim(),
          interval_secs: intervalSecs,
          keep_last: keepLast,
          max_age_secs: maxAgeSecs,
          enabled: true,
        },
        csrfToken,
      );
      toast(t('deliverySecurity.schedule_saved', { id: schedId.trim() }), 'success');
      onOpenChange(false);
      setSchedId('');
      setSchedDataset('');
      await onSaved();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('common.save_failed_status', { status: err.status })
          : t('deliverySecurity.schedule_save_failed'),
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t('deliverySecurity.add_schedule')}</SheetTitle>
          <SheetDescription>{t('deliverySecurity.add_schedule_desc')}</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            <FormField label={t('schedules.schedule_id')}>
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={schedId}
                  onChange={(e) => setSchedId(e.target.value)}
                  placeholder="hourly-prod-datasets"
                  className="font-code"
                />
              )}
            </FormField>
            {takenIds.includes(schedId.trim()) && (
              <p role="alert" className="text-sm font-medium text-warn">
                {t('deliverySecurity.schedule_id_taken')}
              </p>
            )}
            <FormField label={t('schedules.dataset')}>
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={schedDataset}
                  onChange={(e) => setSchedDataset(e.target.value)}
                  placeholder="prod-tables"
                  className="font-code"
                />
              )}
            </FormField>
              <FormField label={t('deliverySecurity.interval_secs')}>
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={60}
                    value={schedIntervalSecs}
                    onChange={(e) => setSchedIntervalSecs(e.target.value)}
                    className="tabular-nums"
                  />
                )}
              </FormField>
              <FormField label={t('deliverySecurity.keep_last')}>
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={1}
                    value={schedKeepLast}
                    onChange={(e) => setSchedKeepLast(e.target.value)}
                    className="tabular-nums"
                  />
                )}
              </FormField>
              <FormField label={t('deliverySecurity.max_age_secs')}>
                {({ id }) => (
                  <Input
                    id={id}
                    type="number"
                    min={60}
                    value={schedMaxAgeSecs}
                    onChange={(e) => setSchedMaxAgeSecs(e.target.value)}
                    className="tabular-nums"
                  />
                )}
              </FormField>
            <p className="rounded-lg bg-sunk px-3 py-2 text-sm wrap-anywhere">
              {t('deliverySecurity.schedule_effect', {
                dataset: schedDataset.trim() || t('deliverySecurity.schedule_effect_dataset'),
                interval: spanText(intervalSecs),
                keep: number(keepLast),
                max: spanText(maxAgeSecs),
              })}
            </p>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              {t('op.cancel')}
            </Button>
            <Button type="submit" variant="primary" loading={busy}>
              {t('deliverySecurity.save_schedule')}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
