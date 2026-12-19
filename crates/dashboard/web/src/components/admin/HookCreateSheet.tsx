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

export function HookCreateSheet({ open, onOpenChange, csrfToken, onSaved }: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  csrfToken: string;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [form, setForm] = React.useState(INITIAL);
  const [busy, setBusy] = React.useState(false);
  const patch = (p: Partial<typeof INITIAL>) => setForm((prev) => ({ ...prev, ...p }));
  const field = (id: string, labelKey: string, value: string, onChange: (v: string) => void, props?: React.ComponentProps<typeof Input>) => (
    <div className="space-y-1.5">
      <label htmlFor={id} className="block text-xs font-medium text-ink">{t(labelKey)}</label>
      <Input id={id} value={value} onChange={(e) => onChange(e.target.value)} {...props} />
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
      toast(t('hooks.toast_saved', { name }), 'success');
      setForm((prev) => ({ ...prev, id: '', name: '', url: '', eventFilter: '', secret: '' }));
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast(err instanceof ApiError ? t('common.save_failed_status', { status: err.status }) : t('hooks.toast_save_failed'), 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t('hooks.add_title')}</SheetTitle>
          <SheetDescription>{t('hooks.add_desc')}</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            {field('hook-sheet-id', 'hooks.hook_id', form.id, (id) => patch({ id }), { required: true, maxLength: 128, placeholder: 'ops-pagerduty-primary', className: 'font-code' })}
            {field('hook-sheet-name', 'hooks.display_name', form.name, (name) => patch({ name }), { required: true, maxLength: 128, placeholder: 'Primary Ops Escalation' })}
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-ink">{t('hooks.provider_preset')}</label>
                <Select value={form.preset} onValueChange={(v) => patch({ preset: v as HookPreset })}>
                  <SelectTrigger aria-label={t('hooks.preset_label')}><SelectValue /></SelectTrigger>
                  <SelectContent>{PRESETS.map(([v, label]) => <SelectItem key={v} value={v}>{label}</SelectItem>)}</SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-ink">{t('hooks.min_severity')}</label>
                <Select value={form.severity} onValueChange={(v) => patch({ severity: v as HookSeverity })}>
                  <SelectTrigger aria-label={t('hooks.min_severity_label')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {(['info', 'warning', 'critical'] as const).map((s) => <SelectItem key={s} value={s}>{t(`hooks.severity_${s}`)}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
            </div>
            {field('hook-sheet-url', 'hooks.destination_url', form.url, (url) => patch({ url }), { type: 'url', required: true, maxLength: 2048, placeholder: 'https://hooks.example.com/services/...', className: 'font-code' })}
            {field('hook-sheet-events', 'hooks.event_filter', form.eventFilter, (eventFilter) => patch({ eventFilter }), { placeholder: 'io.gamja.node.fenced, io.gamja.scrub.mismatch', className: 'font-code' })}
            <div className="grid grid-cols-2 gap-3">
              {field('hook-sheet-dedup', 'hooks.dedup_window', form.dedupSecs, (dedupSecs) => patch({ dedupSecs }), { type: 'number', min: 0, max: 86400, className: 'font-code tabular-nums' })}
              <div className="flex items-end justify-between rounded-lg border border-line px-3 py-2">
                <span className="text-xs font-medium text-ink">{t('hooks.enabled')}</span>
                <Switch checked={form.enabled} onCheckedChange={(enabled) => patch({ enabled })} aria-label={t('hooks.enabled_label')} />
              </div>
            </div>
            {field('hook-sheet-secret', 'hooks.hmac_secret', form.secret, (secret) => patch({ secret }), { type: 'password', autoComplete: 'new-password', maxLength: 1024, placeholder: t('hooks.secret_placeholder') })}
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>{t('op.cancel')}</Button>
            <Button type="submit" variant="primary" loading={busy}>{t('hooks.save_hook')}</Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
