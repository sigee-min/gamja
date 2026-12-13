import * as React from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ApiError, copyUserObject } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { BucketObject, Locale } from '@/lib/types';

export interface CopyObjectDialogProps {
  selectedBucket: string;
  buckets: string[];
  csrfToken: string;
  locale: Locale;
  target: BucketObject | null;
  onTargetChange: (obj: BucketObject | null) => void;
  onReloadObjects: () => Promise<void>;
}

export function CopyObjectDialog({
  selectedBucket,
  buckets,
  csrfToken,
  locale,
  target,
  onTargetChange,
  onReloadObjects,
}: CopyObjectDialogProps) {
  const { toast } = useToast();
  const [destBucket, setDestBucket] = React.useState(selectedBucket);
  const [destKey, setDestKey] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (target) {
      setDestBucket(selectedBucket);
      setDestKey(`${target.key}.copy`);
    }
  }, [target, selectedBucket]);

  async function handleCopyObject(event: React.FormEvent) {
    event.preventDefault();
    if (!target || !destBucket || !destKey.trim() || busy) return;
    setBusy(true);
    try {
      await copyUserObject(
        {
          source_bucket: selectedBucket,
          source_key: target.key,
          dest_bucket: destBucket,
          dest_key: destKey.trim(),
          version: target.version,
        },
        csrfToken,
      );
      toast(t('buckets.copied', { dest: `${destBucket}/${destKey.trim()}` }, locale), 'success');
      onTargetChange(null);
      await onReloadObjects();
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('buckets.copy_failed_status', { status: err.status }, locale)
          : t('buckets.copy_failed', undefined, locale),
        err,
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={Boolean(target)}
      onOpenChange={(open) => {
        if (!open) onTargetChange(null);
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('user.copy', undefined, locale)}</DialogTitle>
          <DialogDescription>
            {t('buckets.copy_desc', { key: target?.key ?? '' }, locale)}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={handleCopyObject} className="space-y-3">
          <div className="space-y-1">
            <label className="block text-xs font-medium text-ink">{t('buckets.dest_bucket_label', undefined, locale)}</label>
            <Select value={destBucket} onValueChange={setDestBucket}>
              <SelectTrigger aria-label={t('buckets.dest_bucket_aria', undefined, locale)}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {buckets.map((b) => (
                  <SelectItem key={b} value={b}>
                    {b}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <label className="block text-xs font-medium text-ink">{t('buckets.dest_key_label', undefined, locale)}</label>
            <Input
              value={destKey}
              onChange={(e) => setDestKey(e.target.value)}
              className="font-code text-xs"
              required
            />
          </div>
          <DialogFooter>
            <Button variant="secondary" onClick={() => onTargetChange(null)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" disabled={busy || !destKey.trim()}>
              {t('user.copy', undefined, locale)}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
