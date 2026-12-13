import * as React from 'react';
import { Copy } from 'lucide-react';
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
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { ApiError, presignUserObject } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { BucketObject, Locale, PresignObjectResponse } from '@/lib/types';

export interface PresignObjectDialogProps {
  selectedBucket: string;
  csrfToken: string;
  locale: Locale;
  target: BucketObject | null;
  onTargetChange: (obj: BucketObject | null) => void;
}

export function PresignObjectDialog({
  selectedBucket,
  csrfToken,
  locale,
  target,
  onTargetChange,
}: PresignObjectDialogProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const [method, setMethod] = React.useState<'GET' | 'PUT'>('GET');
  const [ttlSecs, setTtlSecs] = React.useState('3600');
  const [result, setResult] = React.useState<PresignObjectResponse | null>(null);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (target) {
      setMethod('GET');
      setTtlSecs('3600');
      setResult(null);
    }
  }, [target]);

  async function handlePresignObject(event: React.FormEvent) {
    event.preventDefault();
    if (!target || busy) return;
    setBusy(true);
    try {
      const ttl = Math.min(604800, Math.max(60, Number(ttlSecs) || 3600));
      const res = await presignUserObject(
        {
          bucket: selectedBucket,
          key: target.key,
          method,
          expires_secs: ttl,
        },
        csrfToken,
      );
      setResult(res);
      toast(t('buckets.presign_generated', undefined, locale), 'success');
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('buckets.presign_unavailable', { status: err.status }, locale)
          : t('buckets.presign_failed', undefined, locale),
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
        if (!open) {
          onTargetChange(null);
          setResult(null);
        }
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('user.presign', undefined, locale)}</DialogTitle>
          <DialogDescription>{target?.key}</DialogDescription>
        </DialogHeader>
        <form onSubmit={handlePresignObject} className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label className="block text-xs font-medium text-ink">{t('buckets.presign_method', undefined, locale)}</label>
              <Select
                value={method}
                onValueChange={(v) => setMethod(v === 'PUT' ? 'PUT' : 'GET')}
              >
                <SelectTrigger aria-label={t('buckets.presign_method_aria', undefined, locale)}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="GET">{t('buckets.presign_get', undefined, locale)}</SelectItem>
                  <SelectItem value="PUT">{t('buckets.presign_put', undefined, locale)}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <label className="block text-xs font-medium text-ink">{t('buckets.presign_ttl', undefined, locale)}</label>
              <Input
                type="number"
                min={60}
                max={604800}
                value={ttlSecs}
                onChange={(e) => setTtlSecs(e.target.value)}
                className="font-code tabular-nums"
              />
            </div>
          </div>

          {result && (
            <div className="space-y-2 rounded-lg border border-line bg-canvas p-3">
              <div className="flex items-center justify-between">
                <span className="text-2xs font-medium text-muted">
                  {result.method} URL
                </span>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    void copy(result.url, {
                      onSuccess: () => toast(t('buckets.presign_copied', undefined, locale), 'success'),
                    })
                  }
                  icon={Copy}
                >
                  {t('buckets.copy_url', undefined, locale)}
                </Button>
              </div>
              <pre className="max-h-28 overflow-auto break-all whitespace-pre-wrap font-code text-2xs text-ink">
                {result.url}
              </pre>
            </div>
          )}

          <DialogFooter>
            <Button variant="secondary" onClick={() => onTargetChange(null)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button type="submit" variant="primary" loading={busy}>
              {t('buckets.generate_url', undefined, locale)}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
