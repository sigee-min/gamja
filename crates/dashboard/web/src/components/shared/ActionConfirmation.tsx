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
import type { Locale } from '@/lib/types';

interface ConfirmationDialogProps {
  open: boolean;
  onClose: () => void;
  /** Never pass a secret in a text. */
  title: React.ReactNode;
  description: React.ReactNode;
  /** Details between the texts and the buttons. */
  children?: React.ReactNode;
  actionLabel: string;
  variant?: 'primary' | 'danger';
  disabled?: boolean;
  /** Language of Cancel, for an owner that is given its own. */
  locale?: Locale;
  /** Runs at most once for each opening, before `onClose`. */
  onConfirm: () => void;
  /** Without it, or unless it prevents the default, focus returns to what had it before. */
  onCloseAutoFocus?: (event: Event, confirmed: boolean) => void;
}

/** The one confirmation question. Its owner keeps the target and runs the action. */
export function ConfirmationDialog({
  open,
  onClose,
  title,
  description,
  children,
  actionLabel,
  variant = 'danger',
  disabled,
  locale,
  onConfirm,
  onCloseAutoFocus,
}: ConfirmationDialogProps) {
  const confirmedRef = React.useRef(false);
  React.useLayoutEffect(() => {
    if (open) confirmedRef.current = false;
  }, [open]);

  function confirm() {
    if (confirmedRef.current) return;
    confirmedRef.current = true;
    onConfirm();
  }

  return (
    <AlertDialog open={open} onOpenChange={onClose}>
      <AlertDialogContent onCloseAutoFocus={(event) => onCloseAutoFocus?.(event, confirmedRef.current)}>
        <AlertDialogHeader className="min-w-0 break-words">
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        {children}
        <AlertDialogFooter>
          <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
          <AlertDialogAction variant={variant} disabled={disabled} onClick={confirm}>
            {actionLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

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

  function ask() {
    const anchor = anchorRef.current;
    originRef.current = {
      control: [...(anchor?.querySelectorAll('button') ?? [])].at(-1),
      panel: anchor?.closest('[tabindex]'),
    };
    setOpen(true);
  }

  // A confirmed action disables or removes its control, so focus moves to the panel around it.
  function returnFocus(event: Event, confirmed: boolean) {
    event.preventDefault();
    const { control, panel } = originRef.current;
    const usable = !confirmed && control?.isConnected && control.matches(':enabled');
    const target = usable ? control : panel;
    if (target instanceof HTMLElement) target.focus({ preventScroll: true });
  }

  return (
    <div ref={anchorRef} className="contents">
      {children(ask)}
      <ConfirmationDialog
        open={open}
        onClose={() => setOpen(false)}
        title={t(`confirm.${action}_title`, params)}
        description={t(`confirm.${action}_body`, params)}
        actionLabel={t(`confirm.${action}_action`)}
        disabled={disabled}
        onConfirm={onConfirm}
        onCloseAutoFocus={returnFocus}
      />
    </div>
  );
}
