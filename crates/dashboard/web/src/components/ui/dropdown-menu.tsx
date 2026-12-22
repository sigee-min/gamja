import * as React from 'react';
import * as MenuPrimitive from '@radix-ui/react-dropdown-menu';
import { Check } from 'lucide-react';
import { cn } from '@/lib/utils';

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

export const DropdownMenuContent = React.forwardRef<
  React.ElementRef<typeof MenuPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof MenuPrimitive.Content> & { tone?: 'light' | 'obsidian' }
>(({ className, sideOffset = 6, tone = 'light', ...props }, ref) => (
  <MenuPrimitive.Portal>
    <MenuPrimitive.Content
      ref={ref}
      sideOffset={sideOffset}
      className={cn(
        'menu-pop z-50 min-w-48 overflow-hidden rounded-xl border p-1 shadow-xl focus:outline-none',
        tone === 'obsidian'
          ? 'border-line bg-line text-ink'
          : 'border-line bg-card text-ink',
        className,
      )}
      {...props}
    />
  </MenuPrimitive.Portal>
));
DropdownMenuContent.displayName = MenuPrimitive.Content.displayName;

const ITEM_CLASSES =
  'relative flex cursor-default items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs outline-none transition-gamja-fast select-none data-[disabled]:opacity-50 data-[highlighted]:bg-current/10';

export const DropdownMenuItem = React.forwardRef<
  React.ElementRef<typeof MenuPrimitive.Item>,
  React.ComponentPropsWithoutRef<typeof MenuPrimitive.Item>
>(({ className, ...props }, ref) => (
  <MenuPrimitive.Item ref={ref} className={cn(ITEM_CLASSES, className)} {...props} />
));
DropdownMenuItem.displayName = MenuPrimitive.Item.displayName;

export const DropdownMenuRadioItem = React.forwardRef<
  React.ElementRef<typeof MenuPrimitive.RadioItem>,
  React.ComponentPropsWithoutRef<typeof MenuPrimitive.RadioItem>
>(({ className, children, ...props }, ref) => (
  <MenuPrimitive.RadioItem ref={ref} className={cn(ITEM_CLASSES, 'pr-7', className)} {...props}>
    {children}
    <MenuPrimitive.ItemIndicator className="absolute right-2.5 inline-flex">
      <Check className="h-3.5 w-3.5" />
    </MenuPrimitive.ItemIndicator>
  </MenuPrimitive.RadioItem>
));
DropdownMenuRadioItem.displayName = MenuPrimitive.RadioItem.displayName;

export function DropdownMenuLabel({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('px-2.5 pt-1.5 pb-1 text-2xs font-medium opacity-60', className)} {...props} />;
}

export function DropdownMenuSeparator({ className }: { className?: string }) {
  return <MenuPrimitive.Separator className={cn('-mx-1 my-1 h-px bg-current/10', className)} />;
}
