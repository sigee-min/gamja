import { Check, Plus } from 'lucide-react';
import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import type { HookFormInput } from '@/components/shared/useHookActions';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';
import type { HookPreset, HookSeverity, Locale } from '@/lib/types';

const ADMIN_PRESETS: ReadonlyArray<readonly [HookPreset, string]> = [
  ['webhook', 'Webhook (HMAC)'], ['slack', 'Slack'], ['discord', 'Discord'],
  ['teams', 'Teams'], ['pager_duty', 'PagerDuty'], ['opsgenie', 'Opsgenie'],
];
const USER_PRESET_EVENTS = ['object.created', 'object.deleted', 'table.item.*', 'registry.image.pushed'] as const;

export interface HookCreateSheetProps {
  surface: 'admin' | 'user';
  open: boolean;
  onOpenChange: (open: boolean) => void;
  saving: boolean;
  locale?: Locale;
  /** Saving under one of these IDs replaces that webhook. */
  takenIds?: readonly string[];
  onSubmit: (input: HookFormInput) => Promise<boolean>;
}

export function HookCreateSheet({
  surface,
  open,
  onOpenChange,
  saving,
  locale,
  takenIds,
  onSubmit,
}: HookCreateSheetProps) {
  const isAdmin = surface === 'admin';
  const tr = (key: string) => t(key, undefined, locale);
  const [form, setForm] = React.useState<HookFormInput>(() => ({
    id: '',
    name: '',
    preset: 'webhook',
    severity: isAdmin ? 'warning' : 'info',
    url: '',
    eventFilter: isAdmin ? '' : 'object.created, object.deleted',
    secret: '',
    dedupSecs: isAdmin ? '60' : '30',
    enabled: true,
  }));
  const patch = (p: Partial<HookFormInput>) => setForm((prev) => ({ ...prev, ...p }));
  const tokens = form.eventFilter.split(',').map((s) => s.trim()).filter(Boolean);
  const presets: ReadonlyArray<readonly [HookPreset, string]> = isAdmin
    ? ADMIN_PRESETS
    : [['webhook', tr('webhooks.preset_webhook')], ['slack', 'Slack'], ['discord', 'Discord']];

  const inputField = (
    key: 'id' | 'name' | 'url' | 'dedupSecs' | 'secret' | 'eventFilter',
    labelKey: string,
    props?: React.ComponentProps<typeof Input>,
    hintKey?: string,
  ) => (
    <FormField label={tr(labelKey)}>
      {({ id }) => (
        <>
          <Input
            id={id}
            value={form[key]}
            onChange={(e) => patch({ [key]: e.target.value })}
            aria-describedby={hintKey && `${id}-hint`}
            {...props}
          />
          {hintKey && <p id={`${id}-hint`} className="text-sm text-ink3">{tr(hintKey)}</p>}
        </>
      )}
    </FormField>
  );

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (await onSubmit(form)) {
      setForm((prev) => ({ ...prev, id: '', name: '', url: '', secret: '', ...(isAdmin ? { eventFilter: '' } : {}) }));
      onOpenChange(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{tr(isAdmin ? 'deliverySecurity.add_hook' : 'webhooks.add_title')}</SheetTitle>
          <SheetDescription>{tr(isAdmin ? 'deliverySecurity.add_hook_desc' : 'webhooks.add_desc')}</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            {inputField('name', isAdmin ? 'deliverySecurity.hook_name' : 'webhooks.field_name', { required: true, maxLength: 128, placeholder: isAdmin ? 'Ops alerts' : 'RAG Pipeline Trigger' })}
            {inputField('id', isAdmin ? 'deliverySecurity.hook_id' : 'webhooks.field_id', { required: true, maxLength: 128, placeholder: isAdmin ? 'ops-alerts' : 'rag-ingest-hook', className: 'font-code' })}
            {takenIds?.includes(form.id.trim()) && (
              <p role="alert" className="text-sm font-medium text-warn">{tr('deliverySecurity.hook_id_taken')}</p>
            )}
            <FormField label={tr(isAdmin ? 'deliverySecurity.receiver' : 'webhooks.field_preset')}>
              {(control) => (
                <Select value={form.preset} onValueChange={(v) => patch({ preset: v as HookPreset })}>
                  <SelectTrigger {...control}><SelectValue /></SelectTrigger>
                  <SelectContent>{presets.map(([v, label]) => <SelectItem key={v} value={v}>{label}</SelectItem>)}</SelectContent>
                </Select>
              )}
            </FormField>
            {inputField('url', isAdmin ? 'hooks.destination_url' : 'webhooks.field_url', { type: 'url', required: true, maxLength: 2048, placeholder: isAdmin ? 'https://hooks.example.com/services/...' : 'https://hooks.example.com/events', className: 'font-code' })}
            {isAdmin && (
              <FormField label={tr('deliverySecurity.sends')}>
                {(control) => (
                  <Select value={form.severity} onValueChange={(v) => patch({ severity: v as HookSeverity })}>
                    <SelectTrigger {...control}><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {(['info', 'warning', 'critical'] as const).map((s) => <SelectItem key={s} value={s}>{tr(`deliverySecurity.sends_${s}`)}</SelectItem>)}
                    </SelectContent>
                  </Select>
                )}
              </FormField>
            )}
            {isAdmin ? (
              inputField('eventFilter', 'deliverySecurity.hook_events', { placeholder: 'io.gamja.node.fenced, io.gamja.scrub.mismatch', className: 'font-code' }, 'deliverySecurity.hook_events_hint')
            ) : (
              <fieldset>
                <legend className="sr-only">{tr('webhooks.field_filter')}</legend>
                <FormField label={tr('webhooks.field_filter')} className="space-y-2">
                  {({ id }) => (
                    <>
                      <div className="flex flex-wrap gap-2">
                        {USER_PRESET_EVENTS.map((evName) => (
                          <Button
                            key={evName}
                            type="button"
                            size="sm"
                            icon={tokens.includes(evName) ? Check : Plus}
                            aria-pressed={tokens.includes(evName)}
                            onClick={() => patch({ eventFilter: (tokens.includes(evName) ? tokens.filter((i) => i !== evName) : [...tokens, evName]).join(', ') })}
                            className={tokens.includes(evName) ? 'font-code border-accent bg-accent-soft' : 'font-code'}
                          >
                            {evName}
                          </Button>
                        ))}
                      </div>
                      <Input id={id} value={form.eventFilter} onChange={(e) => patch({ eventFilter: e.target.value })} placeholder="object.created, table.item.*" className="font-code text-sm" />
                    </>
                  )}
                </FormField>
              </fieldset>
            )}
            {inputField('dedupSecs', isAdmin ? 'deliverySecurity.hook_dedup' : 'webhooks.field_dedup', { type: 'number', min: 0, max: 86400, className: 'tabular-nums' }, isAdmin ? 'deliverySecurity.hook_dedup_hint' : undefined)}
            {inputField('secret', isAdmin ? 'deliverySecurity.hook_secret' : 'webhooks.field_secret', { type: 'password', autoComplete: 'new-password', maxLength: 1024, placeholder: isAdmin ? undefined : tr('webhooks.secret_ph') }, isAdmin ? 'deliverySecurity.hook_secret_hint' : undefined)}
            <FormField label={tr(isAdmin ? 'deliverySecurity.hook_on' : 'webhooks.enabled')} className="flex items-center justify-between space-y-0">
              {(control) => <Switch {...control} checked={form.enabled} onCheckedChange={(enabled) => patch({ enabled })} />}
            </FormField>
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)} disabled={saving}>{tr('op.cancel')}</Button>
            <Button type="submit" variant="primary" loading={saving}>{tr(isAdmin ? 'deliverySecurity.save_hook' : 'webhooks.save')}</Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
