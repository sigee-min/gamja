import * as React from 'react';
import * as SelectPrimitive from '@radix-ui/react-select';
import { Check, ChevronDown } from 'lucide-react';
import { cn } from '@/lib/utils';
import { POPUP_CLASSES, POPUP_ITEM_CLASSES } from './dropdown-menu';
import { Surface } from './motion';

export const Select = SelectPrimitive.Root;
export type SelectProps = React.ComponentPropsWithoutRef<typeof SelectPrimitive.Root>;
export const SelectValue = SelectPrimitive.Value;

export const SelectTrigger = React.forwardRef<
  React.ElementRef<typeof SelectPrimitive.Trigger>,
  React.ComponentPropsWithoutRef<typeof SelectPrimitive.Trigger> & { size?: 'sm' | 'md' }
>(({ className, children, size = 'md', ...props }, ref) => (
  <SelectPrimitive.Trigger
    ref={ref}
    className={cn(
      'inline-flex w-full min-w-0 items-center justify-between gap-2 rounded-md border border-control bg-card px-3 text-left text-sm text-ink transition hover:bg-sunk disabled:cursor-not-allowed disabled:border-line disabled:bg-sunk disabled:text-ink3 phone:h-11',
      size === 'sm' ? 'h-8' : 'h-9',
      className,
    )}
    {...props}
  >
    <span className="truncate">{children}</span>
    <SelectPrimitive.Icon asChild>
      <ChevronDown className="h-4 w-4 shrink-0 text-ink3" />
    </SelectPrimitive.Icon>
  </SelectPrimitive.Trigger>
));
SelectTrigger.displayName = SelectPrimitive.Trigger.displayName;

type ViewportProps = React.ComponentPropsWithoutRef<typeof SelectPrimitive.Viewport>;

/**
 * Radix's Viewport renders an inline <style> next to the list (it only hides the scrollbar).
 * The console's CSP blocks and reports that tag, so render everything but the style.
 */
const SelectViewport = React.forwardRef<HTMLDivElement, ViewportProps>((props, ref) => {
  const { render } = SelectPrimitive.Viewport as unknown as {
    render: React.ForwardRefRenderFunction<HTMLDivElement, ViewportProps>;
  };
  const { children } = (render(props, ref) as React.ReactElement<React.PropsWithChildren>).props;
  return React.Children.toArray(children).filter(
    (child) => !React.isValidElement(child) || child.type !== 'style',
  );
});
SelectViewport.displayName = SelectPrimitive.Viewport.displayName;

export const SelectContent = React.forwardRef<
  React.ElementRef<typeof SelectPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof SelectPrimitive.Content>
>(({ className, children, ...props }, ref) => (
  <SelectPrimitive.Portal>
    <SelectPrimitive.Content
      ref={ref}
      asChild
      position="popper"
      sideOffset={4}
      collisionPadding={8}
      {...props}
    >
      <Surface
        move="popup"
        className={cn(
          POPUP_CLASSES,
          'max-h-[min(20rem,var(--radix-select-content-available-height))] min-w-(--radix-select-trigger-width) overflow-hidden',
          className,
        )}
      >
        <SelectViewport>{children}</SelectViewport>
      </Surface>
    </SelectPrimitive.Content>
  </SelectPrimitive.Portal>
));
SelectContent.displayName = SelectPrimitive.Content.displayName;

export const SelectItem = React.forwardRef<
  React.ElementRef<typeof SelectPrimitive.Item>,
  React.ComponentPropsWithoutRef<typeof SelectPrimitive.Item>
>(({ className, children, ...props }, ref) => (
  <SelectPrimitive.Item ref={ref} className={cn(POPUP_ITEM_CLASSES, 'pr-8', className)} {...props}>
    <SelectPrimitive.ItemText>{children}</SelectPrimitive.ItemText>
    <SelectPrimitive.ItemIndicator className="absolute right-2 inline-flex">
      <Check className="h-4 w-4" />
    </SelectPrimitive.ItemIndicator>
  </SelectPrimitive.Item>
));
SelectItem.displayName = SelectPrimitive.Item.displayName;
