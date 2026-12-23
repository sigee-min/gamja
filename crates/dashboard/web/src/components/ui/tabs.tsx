import * as React from 'react';
import * as TabsPrimitive from '@radix-ui/react-tabs';
import { cn } from '@/lib/utils';
import { Marker, MarkerGroup } from './motion';

const CurrentTabContext = React.createContext<string | undefined>(undefined);

export function Tabs({
  value: given,
  defaultValue,
  onValueChange,
  ...props
}: React.ComponentPropsWithoutRef<typeof TabsPrimitive.Root>) {
  const [own, setOwn] = React.useState(defaultValue);
  const value = given ?? own;
  return (
    <CurrentTabContext value={value}>
      <MarkerGroup>
        <TabsPrimitive.Root
          value={value}
          onValueChange={(next) => {
            setOwn(next);
            onValueChange?.(next);
          }}
          {...props}
        />
      </MarkerGroup>
    </CurrentTabContext>
  );
}

export const TabsList = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.List>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.List>
>(({ className, ...props }, ref) => (
  <TabsPrimitive.List
    ref={ref}
    className={cn(
      'inline-flex items-center gap-4 border-b border-line text-ink3',
      className,
    )}
    {...props}
  />
));
TabsList.displayName = TabsPrimitive.List.displayName;

/** The browser does not scroll to a tab that is partly in view; its focus ring would stay cut. */
function bringIntoList(tab: HTMLElement) {
  for (let box = tab.parentElement; box; box = box.parentElement) {
    if (!/auto|scroll/.test(getComputedStyle(box).overflowX)) continue;
    const { left, right } = box.getBoundingClientRect();
    const own = tab.getBoundingClientRect();
    if (own.left < left) box.scrollLeft += Math.floor(own.left - left);
    else if (own.right > right) box.scrollLeft += Math.ceil(own.right - right);
    return;
  }
}

export const TabsTrigger = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.Trigger>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger>
>(({ className, children, onFocus, ...props }, ref) => {
  const current = React.useContext(CurrentTabContext) === props.value;
  return (
    <TabsPrimitive.Trigger
      ref={ref}
      className={cn(
        'relative -mb-px inline-flex h-9 items-center justify-center rounded-t-md border-b-2 border-transparent px-1 text-sm font-medium whitespace-nowrap transition hover:text-ink disabled:pointer-events-none disabled:opacity-50 data-[state=active]:text-ink phone:h-11',
        // Scrolling lists clip an outline: the ring lies inside the tab, above the marker.
        'focus-visible:outline-none focus-visible:before:absolute focus-visible:before:inset-x-0 focus-visible:before:top-0.5 focus-visible:before:bottom-1 focus-visible:before:rounded-md focus-visible:before:border-2 focus-visible:before:border-accent',
        className,
      )}
      onFocus={(event) => {
        onFocus?.(event);
        // Radix focuses from script on a press, which also matches `:focus-visible`.
        if (event.currentTarget.matches(':focus-visible:not(:active)')) {
          bringIntoList(event.currentTarget);
        }
      }}
      {...props}
    >
      {children}
      {current && (
        <Marker className="absolute inset-x-0 -bottom-0.5 h-0.5 origin-left bg-accent" />
      )}
    </TabsPrimitive.Trigger>
  );
});
TabsTrigger.displayName = TabsPrimitive.Trigger.displayName;

export const TabsContent = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.Content>
>(({ className, ...props }, ref) => (
  <TabsPrimitive.Content
    ref={ref}
    className={cn('mt-4', className)}
    {...props}
  />
));
TabsContent.displayName = TabsPrimitive.Content.displayName;
