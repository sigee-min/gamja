import * as React from 'react';
import * as DialogPrimitive from '@radix-ui/react-dialog';
import { cn } from '@/lib/utils';
import { Dialog, DialogLayer, useFocusReturn } from './dialog';

export const Sheet = Dialog;

export type SheetSide = 'right' | 'left';
export type SheetSize = 'default' | 'master-detail';

const SIDE_CLASSES: Record<SheetSide, string> = {
  right: 'top-0 bottom-(--dock-line,0px) right-0 border-l',
  left: 'top-0 bottom-(--dock-line,0px) left-0 border-r',
};

const SIZE_CLASSES: Record<SheetSize, string> = {
  default: 'w-full max-w-md',
  'master-detail': 'w-full max-w-[452px]',
};

export interface SheetContentProps
  extends React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content> {
  side?: SheetSide;
  size?: SheetSize;
}

export const SheetContent = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Content>,
  SheetContentProps
>((
  {
    side = 'right',
    size = 'master-detail',
    className,
    children,
    onOpenAutoFocus,
    onCloseAutoFocus,
    ...props
  },
  ref,
) => (
  <DialogLayer
    ref={ref}
    scrim="sheetScrim"
    move={side}
    {...useFocusReturn({ onOpenAutoFocus, onCloseAutoFocus })}
    className={cn(
      'fixed z-50 flex flex-col border-line bg-card text-ink shadow-float',
      SIDE_CLASSES[side],
      SIZE_CLASSES[size],
      className,
    )}
    {...props}
  >
    {children}
  </DialogLayer>
));
SheetContent.displayName = 'SheetContent';

export function SheetHeader({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn('flex flex-col gap-1 border-b border-line px-4 py-4 pr-14', className)}
      {...props}
    />
  );
}

export function SheetBody({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('flex-1 overflow-y-auto px-4 py-4', className)} {...props} />;
}

export function SheetFooter({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        'flex items-center justify-end gap-2 border-t border-line px-4 py-3',
        className,
      )}
      {...props}
    />
  );
}

export const SheetTitle = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Title>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Title>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Title
    ref={ref}
    className={cn('text-base font-semibold text-ink', className)}
    {...props}
  />
));
SheetTitle.displayName = DialogPrimitive.Title.displayName;

export const SheetDescription = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Description>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Description>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Description
    ref={ref}
    className={cn('text-sm text-ink2', className)}
    {...props}
  />
));
SheetDescription.displayName = DialogPrimitive.Description.displayName;
