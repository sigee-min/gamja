import type * as React from 'react';
import { Button, type ButtonVariant } from '@/components/ui/button';
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

interface FormSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  onSubmit: React.FormEventHandler<HTMLFormElement>;
  submitLabel: string;
  submitVariant?: ButtonVariant;
  /** Disables submit without the spinner that `busy` shows. */
  submitDisabled?: boolean;
  busy?: boolean;
  /** Holds only Cancel. Escape, the scrim and the close button always close. */
  cancelDisabled?: boolean;
  locale?: Locale;
  children: React.ReactNode;
}

/** The one layout of a form in a right sheet; the form's owner keeps its draft, checks and request. */
export function FormSheet({
  open, onOpenChange, title, description, onSubmit, submitLabel, submitVariant = 'primary', submitDisabled, busy, cancelDisabled, locale, children,
}: FormSheetProps) {
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
          <SheetDescription>{description}</SheetDescription>
        </SheetHeader>
        <form onSubmit={onSubmit} className="flex flex-1 flex-col overflow-hidden">
          <SheetBody className="space-y-4">{children}</SheetBody>
          <SheetFooter>
            <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={cancelDisabled}>{t('op.cancel', undefined, locale)}</Button>
            <Button type="submit" variant={submitVariant} loading={busy} disabled={submitDisabled}>{submitLabel}</Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
