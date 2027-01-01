import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import type { HookFormInput } from '@/components/shared/useHookActions';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

export interface HookFields {
  draft: HookFormInput;
  patch: (change: Partial<HookFormInput>) => void;
  /** A text control bound to one value of the draft. */
  input: (
    labelKey: string,
    key: 'id' | 'name' | 'url' | 'secret' | 'eventFilter' | 'dedupSecs',
    props?: React.ComponentProps<typeof Input>,
    hintKey?: string,
  ) => React.ReactNode;
}

/** What a saved webhook never leaves behind for the next one. */
const CLEARED = { id: '', name: '', url: '', secret: '' };

export interface HookCreateSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSubmit: (input: HookFormInput) => Promise<boolean>;
  defaults: Pick<HookFormInput, 'severity' | 'eventFilter' | 'dedupSecs'>;
  textKeys: { title: string; description: string; submit: string };
  locale?: Locale;
  /** A saved webhook also empties the event filter; otherwise the next one starts with it. */
  clearsEventFilter?: boolean;
  /** Cancel waits for a running save. Escape and the close button never do. */
  locksCancel?: boolean;
  children: (fields: HookFields) => React.ReactNode;
}

/** Owns the draft of one new webhook, from its defaults to the reset after a save. */
export function HookCreateSheet({
  open, onOpenChange, onSubmit, defaults, textKeys, locale, clearsEventFilter, locksCancel, children,
}: HookCreateSheetProps) {
  const [draft, setDraft] = React.useState<HookFormInput>({ ...CLEARED, preset: 'webhook', enabled: true, ...defaults });
  const [saving, setSaving] = React.useState(false);
  const patch: HookFields['patch'] = (change) => setDraft((prev) => ({ ...prev, ...change }));
  const input: HookFields['input'] = (labelKey, key, props, hintKey) => (
    <FormField label={t(labelKey, undefined, locale)}>
      {({ id }) => (
        <>
          <Input id={id} value={draft[key]} onChange={(e) => patch({ [key]: e.target.value })} aria-describedby={hintKey && `${id}-hint`} {...props} />
          {hintKey && <p id={`${id}-hint`} className="text-sm text-ink3">{t(hintKey, undefined, locale)}</p>}
        </>
      )}
    </FormField>
  );

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (saving) return;
    setSaving(true);
    try {
      if (await onSubmit(draft)) {
        patch({ ...CLEARED, ...(clearsEventFilter && { eventFilter: '' }) });
        onOpenChange(false);
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{t(textKeys.title, undefined, locale)}</SheetTitle>
          <SheetDescription>{t(textKeys.description, undefined, locale)}</SheetDescription>
        </SheetHeader>
        <form onSubmit={handleSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">{children({ draft, patch, input })}</SheetBody>
          <SheetFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)} disabled={locksCancel && saving}>{t('op.cancel', undefined, locale)}</Button>
            <Button type="submit" variant="primary" loading={saving}>{t(textKeys.submit, undefined, locale)}</Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
