import { t } from '@/lib/i18n';
import * as React from 'react';
import { useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { Switch } from '@/components/ui/switch';
import { ApiError, upsertHook } from '@/lib/api';
import type { HookPreset, HookSeverity } from '@/lib/types';

const INITIAL = {
  id: '', name: '', preset: 'webhook' as HookPreset, severity: 'warning' as HookSeverity,
  url: '', eventFilter: '', dedupSecs: '60', secret: '', enabled: true,
};
const PRESETS: Array<[HookPreset, string]> = [
  ['webhook', 'Webhook (HMAC)'], ['slack', 'Slack'], ['discord', 'Discord'],
  ['teams', 'Teams'], ['pager_duty', 'PagerDuty'], ['opsgenie', 'Opsgenie'],
];

export function HookCreateSheet({ open, onOpenChange, takenIds, csrfToken, onSaved }: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Saving under one of these IDs replaces that webhook. */
  takenIds: string[];
  csrfToken: string;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [form, setForm] = React.useState(INITIAL);
  const [busy, setBusy] = React.useState(false);
  const patch = (p: Partial<typeof INITIAL>) => setForm((prev) => ({ ...prev, ...p }));
  const field = (id: string, labelKey: string, value: string, onChange: (v: string) => void, props?: React.ComponentProps<typeof Input>, hintKey?: string) => (
    <div className="space-y-2">
      <label htmlFor={id} className="block text-sm font-medium text-ink">{t(labelKey)}</label>
      <Input id={id} value={value} onChange={(e) => onChange(e.target.value)} aria-describedby={hintKey && `${id}-hint`} {...props} />
      {hintKey && <p id={`${id}-hint`} className="text-sm text-ink3">{t(hintKey)}</p>}
    </div>
  );

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const id = form.id.trim();
    const name = form.name.trim();
    const url = form.url.trim();
    if (!id || !name || !url) return;
    setBusy(true);
    try {
      await upsertHook({
        id, name, preset: form.preset, url, enabled: form.enabled,
        dedup_window_secs: Math.max(0, Number(form.dedupSecs) || 0),
        ...(form.secret.trim() ? { secret: form.secret.trim() } : {}),
        filter: { event_types: form.eventFilter.split(',').map((s) => s.trim()).filter(Boolean), min_severity: form.severity, subjects: [] },
      }, csrfToken);
      toast(t('deliverySecurity.hook_saved', { name }), 'success');
      setForm((prev) => ({ ...prev, id: '', name: '', url: '', eventFilter: '', secret: '' }));
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast(err instanceof ApiError ? t('common.save_failed_status', { status: err.status }) : t('deliverySecurity.hook_save_failed'), 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t('deliverySecurity.add_hook')}</SheetTitle>
          <SheetDescription>{t('deliverySecurity.add_hook_desc')}</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            {field('hook-sheet-name', 'deliverySecurity.hook_name', form.name, (name) => patch({ name }), { required: true, maxLength: 128, placeholder: 'Ops alerts' })}
            {field('hook-sheet-id', 'deliverySecurity.hook_id', form.id, (id) => patch({ id }), { required: true, maxLength: 128, placeholder: 'ops-alerts', className: 'font-code' })}
            {takenIds.includes(form.id.trim()) && (
              <p role="alert" className="text-sm font-medium text-warn">{t('deliverySecurity.hook_id_taken')}</p>
            )}
            <div className="space-y-2">
              <label id="hook-sheet-preset" className="block text-sm font-medium text-ink">{t('deliverySecurity.receiver')}</label>
              <Select value={form.preset} onValueChange={(v) => patch({ preset: v as HookPreset })}>
                <SelectTrigger aria-labelledby="hook-sheet-preset"><SelectValue /></SelectTrigger>
                <SelectContent>{PRESETS.map(([v, label]) => <SelectItem key={v} value={v}>{label}</SelectItem>)}</SelectContent>
              </Select>
            </div>
            {field('hook-sheet-url', 'hooks.destination_url', form.url, (url) => patch({ url }), { type: 'url', required: true, maxLength: 2048, placeholder: 'https://hooks.example.com/services/...', className: 'font-code' })}
            {field('hook-sheet-secret', 'deliverySecurity.hook_secret', form.secret, (secret) => patch({ secret }), { type: 'password', autoComplete: 'new-password', maxLength: 1024 }, 'deliverySecurity.hook_secret_hint')}
            <div className="space-y-2">
              <label id="hook-sheet-severity" className="block text-sm font-medium text-ink">{t('deliverySecurity.sends')}</label>
              <Select value={form.severity} onValueChange={(v) => patch({ severity: v as HookSeverity })}>
                <SelectTrigger aria-labelledby="hook-sheet-severity"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {(['info', 'warning', 'critical'] as const).map((s) => <SelectItem key={s} value={s}>{t(`deliverySecurity.sends_${s}`)}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            {field('hook-sheet-events', 'deliverySecurity.hook_events', form.eventFilter, (eventFilter) => patch({ eventFilter }), { placeholder: 'io.gamja.node.fenced, io.gamja.scrub.mismatch', className: 'font-code' }, 'deliverySecurity.hook_events_hint')}
            {field('hook-sheet-dedup', 'deliverySecurity.hook_dedup', form.dedupSecs, (dedupSecs) => patch({ dedupSecs }), { type: 'number', min: 0, max: 86400, className: 'tabular-nums' }, 'deliverySecurity.hook_dedup_hint')}
            <div className="flex items-center justify-between gap-3">
              <span className="text-sm font-medium text-ink">{t('deliverySecurity.hook_on')}</span>
              <Switch checked={form.enabled} onCheckedChange={(enabled) => patch({ enabled })} aria-label={t('deliverySecurity.hook_on')} />
            </div>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>{t('op.cancel')}</Button>
            <Button type="submit" variant="primary" loading={busy}>{t('deliverySecurity.save_hook')}</Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
