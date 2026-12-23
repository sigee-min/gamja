import * as React from 'react';
import * as MenuPrimitive from '@radix-ui/react-dropdown-menu';
import { Check } from 'lucide-react';
import { cn } from '@/lib/utils';
import { Surface } from './motion';

/**
 * Non-modal by default: a modal menu locks scroll through an injected <style> tag,
 * which the console's strict CSP forbids.
 */
export function DropdownMenu({
  modal = false,
  ...props
}: React.ComponentPropsWithoutRef<typeof MenuPrimitive.Root>) {
  return <MenuPrimitive.Root modal={modal} {...props} />;
}

export const DropdownMenuTrigger = MenuPrimitive.Trigger;
export const DropdownMenuRadioGroup = MenuPrimitive.RadioGroup;

/** Shared by menus and selects, so every popup list looks the same. */
export const POPUP_CLASSES =
  'z-50 rounded-lg border border-line bg-card p-1 text-ink shadow-float';
export const POPUP_ITEM_CLASSES =
  'relative flex cursor-default items-center gap-2 rounded-md px-2 py-2 text-sm outline-none select-none data-[disabled]:text-ink3 data-[highlighted]:bg-sunk phone:min-h-11';

export const DropdownMenuContent = React.forwardRef<
  React.ElementRef<typeof MenuPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof MenuPrimitive.Content>
>(({ className, children, sideOffset = 4, ...props }, ref) => (
  <MenuPrimitive.Portal>
    <MenuPrimitive.Content ref={ref} asChild sideOffset={sideOffset} collisionPadding={8} {...props}>
      <Surface
        move="popup"
        className={cn(
          POPUP_CLASSES,
          'max-h-(--radix-dropdown-menu-content-available-height) min-w-48 overflow-y-auto',
          className,
        )}
      >
        {children}
      </Surface>
    </MenuPrimitive.Content>
  </MenuPrimitive.Portal>
));
DropdownMenuContent.displayName = MenuPrimitive.Content.displayName;

export const DropdownMenuItem = React.forwardRef<
  React.ElementRef<typeof MenuPrimitive.Item>,
  React.ComponentPropsWithoutRef<typeof MenuPrimitive.Item>
>(({ className, ...props }, ref) => (
  <MenuPrimitive.Item ref={ref} className={cn(POPUP_ITEM_CLASSES, className)} {...props} />
));
DropdownMenuItem.displayName = MenuPrimitive.Item.displayName;

export const DropdownMenuRadioItem = React.forwardRef<
  React.ElementRef<typeof MenuPrimitive.RadioItem>,
  React.ComponentPropsWithoutRef<typeof MenuPrimitive.RadioItem>
>(({ className, children, ...props }, ref) => (
  <MenuPrimitive.RadioItem
    ref={ref}
    className={cn(POPUP_ITEM_CLASSES, 'pr-8', className)}
    {...props}
  >
    {children}
    <MenuPrimitive.ItemIndicator className="absolute right-2 inline-flex">
      <Check className="h-4 w-4" />
    </MenuPrimitive.ItemIndicator>
  </MenuPrimitive.RadioItem>
));
DropdownMenuRadioItem.displayName = MenuPrimitive.RadioItem.displayName;

export function DropdownMenuLabel({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('px-2 pt-2 pb-1 text-xs text-ink3', className)} {...props} />;
}

export function DropdownMenuSeparator({ className }: { className?: string }) {
  return <MenuPrimitive.Separator className={cn('-mx-1 my-1 h-px bg-line', className)} />;
}
