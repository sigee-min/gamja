import * as React from 'react';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { t } from '@/lib/i18n';

export interface ActionConfirmationProps {
  /** Selects the `confirm.<action>_title`, `_body` and `_action` texts. */
  action: 'hook' | 'webhook' | 'projection' | 'autorag' | 'scim' | 'auto_approve';
  /** Names the target and its scope in the texts. Never pass a secret. */
  params?: Record<string, string | number>;
  /** Blocks the confirm button while the action itself is unavailable. */
  disabled?: boolean;
  onConfirm: () => void;
  /** Renders the control that asks for the action. */
  children: (ask: () => void) => React.ReactNode;
}

/**
 * One deliberate decision before a high-impact action. Render it inside the row it acts on:
 * the question then disappears together with its target.
 */
export function ActionConfirmation({
  action,
  params,
  disabled,
  onConfirm,
  children,
}: ActionConfirmationProps) {
  const [open, setOpen] = React.useState(false);
  const anchorRef = React.useRef<HTMLDivElement>(null);
  const originRef = React.useRef<{ control?: Element; panel?: Element | null }>({});
  const confirmedRef = React.useRef(false);

  function ask() {
    const anchor = anchorRef.current;
    originRef.current = {
      control: [...(anchor?.querySelectorAll('button') ?? [])].at(-1),
      panel: anchor?.closest('[tabindex]'),
    };
    confirmedRef.current = false;
    setOpen(true);
  }

  function confirm() {
    if (confirmedRef.current) return;
    confirmedRef.current = true;
    onConfirm();
  }

  // A confirmed action disables or removes its control, so focus moves to the panel around it.
  function returnFocus(event: Event) {
    event.preventDefault();
    const { control, panel } = originRef.current;
    const usable = !confirmedRef.current && control?.isConnected && control.matches(':enabled');
    const target = usable ? control : panel;
    if (target instanceof HTMLElement) target.focus({ preventScroll: true });
  }

  return (
    <div ref={anchorRef} className="contents">
      {children(ask)}
      <AlertDialog open={open} onOpenChange={setOpen}>
        <AlertDialogContent onCloseAutoFocus={returnFocus}>
          <AlertDialogHeader className="min-w-0 break-words">
            <AlertDialogTitle>{t(`confirm.${action}_title`, params)}</AlertDialogTitle>
            <AlertDialogDescription>{t(`confirm.${action}_body`, params)}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel')}</AlertDialogCancel>
            <AlertDialogAction variant="danger" disabled={disabled} onClick={confirm}>
              {t(`confirm.${action}_action`)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
