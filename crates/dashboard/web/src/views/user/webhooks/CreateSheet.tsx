import { Check, Plus } from 'lucide-react';
import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';
import type { HookPreset, Locale } from '@/lib/types';
import type { CreateUserWebhookInput } from './useUserWebhooks';

const PRESET_EVENTS = ['object.created', 'object.deleted', 'table.item.*', 'registry.image.pushed'] as const;
const INITIAL: CreateUserWebhookInput = {
  id: '', name: '', preset: 'webhook', url: '', eventFilter: 'object.created, object.deleted',
  secret: '', dedupSecs: '30', enabled: true,
};

export interface CreateSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  saving: boolean;
  locale: Locale;
  onSubmit: (input: CreateUserWebhookInput) => Promise<boolean>;
}

export function CreateSheet({ open, onOpenChange, saving, locale, onSubmit }: CreateSheetProps) {
  const [form, setForm] = React.useState<CreateUserWebhookInput>(INITIAL);
  const patch = (p: Partial<CreateUserWebhookInput>) => setForm((prev) => ({ ...prev, ...p }));
  const tokens = form.eventFilter.split(',').map((s) => s.trim()).filter(Boolean);
  const inputField = (labelKey: string, key: 'id' | 'name' | 'url' | 'dedupSecs' | 'secret', props?: React.ComponentProps<typeof Input>) => (
    <FormField label={t(labelKey, undefined, locale)}>
      {({ id }) => <Input id={id} value={form[key]} onChange={(e) => patch({ [key]: e.target.value })} {...props} />}
    </FormField>
  );

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (await onSubmit(form)) {
      onOpenChange(false);
      patch({ id: '', name: '', url: '', secret: '' });
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t('webhooks.add_title', undefined, locale)}</SheetTitle>
          <SheetDescription>{t('webhooks.add_desc', undefined, locale)}</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">
            {inputField('webhooks.field_id', 'id', { required: true, placeholder: 'rag-ingest-hook', className: 'font-code' })}
            {inputField('webhooks.field_name', 'name', { required: true, placeholder: 'RAG Pipeline Trigger' })}
            <FormField label={t('webhooks.field_preset', undefined, locale)}>
              {(control) => (
                <Select value={form.preset} onValueChange={(v) => patch({ preset: v as HookPreset })}>
                  <SelectTrigger {...control}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="webhook">{t('webhooks.preset_webhook', undefined, locale)}</SelectItem>
                    <SelectItem value="slack">Slack</SelectItem>
                    <SelectItem value="discord">Discord</SelectItem>
                  </SelectContent>
                </Select>
              )}
            </FormField>
            {inputField('webhooks.field_url', 'url', { type: 'url', required: true, placeholder: 'https://hooks.example.com/events', className: 'font-code' })}
            <fieldset>
              <legend className="sr-only">{t('webhooks.field_filter', undefined, locale)}</legend>
              <FormField label={t('webhooks.field_filter', undefined, locale)} className="space-y-2">
                {({ id }) => (
                  <>
                    <div className="flex flex-wrap gap-2">
                      {PRESET_EVENTS.map((evName) => (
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
            <div className="grid gap-3 sm:grid-cols-2">
              {inputField('webhooks.field_dedup', 'dedupSecs', { type: 'number', min: 0, max: 86400, className: 'font-code tabular-nums' })}
              <FormField label={t('webhooks.enabled', undefined, locale)} className="flex items-end justify-between space-y-0 rounded-lg border border-line px-3 py-2">
                {(control) => <Switch {...control} checked={form.enabled} onCheckedChange={(enabled) => patch({ enabled })} />}
              </FormField>
            </div>
            {inputField('webhooks.field_secret', 'secret', { type: 'password', autoComplete: 'new-password', placeholder: t('webhooks.secret_ph', undefined, locale) })}
          </SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>{t('op.cancel', undefined, locale)}</Button>
            <Button type="submit" variant="primary" loading={saving}>{t('webhooks.save', undefined, locale)}</Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
