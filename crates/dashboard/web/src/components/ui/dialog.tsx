import * as React from 'react';
import * as DialogPrimitive from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import { Button } from './button';
import { type Move, Surface } from './motion';

const OpenContext = React.createContext(false);

export function DialogOpen({ open, children }: { open: boolean; children: React.ReactNode }) {
  return <OpenContext value={open}>{children}</OpenContext>;
}

/**
 * Ends the content in the same commit as `open`, before its owner clears what it was about. The
 * picture that leaves then still shows what the user saw.
 */
export function WhileOpen({ children }: { children: React.ReactNode }) {
  return React.useContext(OpenContext) && children;
}

export function Dialog(
  props: React.ComponentPropsWithoutRef<typeof DialogPrimitive.Root> & { open: boolean },
) {
  return (
    <DialogOpen open={props.open}>
      <DialogPrimitive.Root {...props} />
    </DialogOpen>
  );
}

export const SCRIM_CLASSES = 'fixed inset-0 z-50 bg-scrim';

/** Shared by Dialog and AlertDialog; tall content scrolls inside, so 844x390 still works. */
export const DIALOG_CLASSES =
  'fixed top-1/2 left-1/2 z-50 grid max-h-[calc(100dvh-2rem-2*var(--dock-line,0px))] w-[calc(100%-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 grid-cols-1 gap-4 overflow-y-auto rounded-lg border border-line bg-card p-6 text-ink shadow-float';

/** Notifications sit above open dialogs and sheets; using one must not close what is below. */
export function keepOpenForNotifications(event: Event) {
  const target = event instanceof CustomEvent ? event.detail.originalEvent.target : event.target;
  if (target instanceof Element && target.closest('.dock-notifications')) event.preventDefault();
}

type FocusHandlers = Pick<
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content>,
  'onOpenAutoFocus' | 'onCloseAutoFocus'
>;

/**
 * Radix returns focus only to its own trigger, but these dialogs open from state. This keeps the
 * control that had focus (for a menu item, the button of its menu) and falls back to the page
 * when that control is gone or disabled.
 */
export function useFocusReturn({ onOpenAutoFocus, onCloseAutoFocus }: FocusHandlers) {
  const openerRef = React.useRef<HTMLElement | null>(null);
  return {
    onOpenAutoFocus(event: Event) {
      const active = document.activeElement as HTMLElement | null;
      const menuButtonId = active?.closest('[role="menu"]')?.getAttribute('aria-labelledby');
      openerRef.current = menuButtonId ? document.getElementById(menuButtonId) : active;
      onOpenAutoFocus?.(event);
    },
    onCloseAutoFocus(event: Event) {
      onCloseAutoFocus?.(event);
      if (event.defaultPrevented) return;
      event.preventDefault();
      openerRef.current?.focus({ preventScroll: true });
      if (document.activeElement === document.body) {
        document.getElementById('main-content')?.focus({ preventScroll: true });
      }
    },
  };
}

/** What a dialog and a sheet have in common: the scrim, the moving panel and its close button. */
export const DialogLayer = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content> & { scrim: Move; move: Move }
>(({ scrim, move, className, children, ...props }, ref) => (
  <WhileOpen>
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay asChild>
        <Surface move={scrim} className={SCRIM_CLASSES} />
      </DialogPrimitive.Overlay>
      <DialogPrimitive.Content
        ref={ref}
        asChild
        onInteractOutside={keepOpenForNotifications}
        onEscapeKeyDown={keepOpenForNotifications}
        {...props}
      >
        <Surface move={move} className={className}>
          {children}
          <DialogPrimitive.Close asChild>
            <Button
              variant="ghost"
              size="icon-sm"
              icon={X}
              aria-label={t('common.close')}
              className="absolute top-3 right-3"
            />
          </DialogPrimitive.Close>
        </Surface>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  </WhileOpen>
));
DialogLayer.displayName = 'DialogLayer';

export const DialogContent = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content>
>(({ className, children, onOpenAutoFocus, onCloseAutoFocus, ...props }, ref) => (
  <DialogLayer
    ref={ref}
    scrim="scrim"
    move="dialog"
    {...useFocusReturn({ onOpenAutoFocus, onCloseAutoFocus })}
    className={cn(DIALOG_CLASSES, className)}
    {...props}
  >
    {children}
  </DialogLayer>
));
DialogContent.displayName = DialogPrimitive.Content.displayName;

export function DialogHeader({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn('flex flex-col gap-2 pr-8 text-left', className)} {...props} />
  );
}

export function DialogFooter({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn('flex flex-col-reverse gap-2 sm:flex-row sm:justify-end', className)}
      {...props}
    />
  );
}

export const DialogTitle = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Title>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Title>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Title
    ref={ref}
    className={cn('text-base font-semibold text-ink', className)}
    {...props}
  />
));
DialogTitle.displayName = DialogPrimitive.Title.displayName;

export const DialogDescription = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Description>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Description>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Description
    ref={ref}
    className={cn('text-sm text-ink2', className)}
    {...props}
  />
));
DialogDescription.displayName = DialogPrimitive.Description.displayName;
