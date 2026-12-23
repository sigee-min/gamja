import * as React from 'react';
import { Command as CommandPrimitive } from 'cmdk';
import { Search } from 'lucide-react';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import { Dialog, DialogContent, DialogTitle } from './dialog';

const Command = React.forwardRef<
  React.ElementRef<typeof CommandPrimitive>,
  React.ComponentPropsWithoutRef<typeof CommandPrimitive>
>(({ className, ...props }, ref) => (
  <CommandPrimitive
    ref={ref}
    className={cn(
      'flex h-full w-full flex-col overflow-hidden bg-card text-ink',
      className,
    )}
    {...props}
  />
));
Command.displayName = CommandPrimitive.displayName;

const CommandInput = React.forwardRef<
  React.ElementRef<typeof CommandPrimitive.Input>,
  React.ComponentPropsWithoutRef<typeof CommandPrimitive.Input>
>(({ className, ...props }, ref) => (
  <div className="flex items-center gap-2 border-b border-line px-3">
    <Search className="h-4 w-4 shrink-0 text-ink3" />
    <CommandPrimitive.Input
      ref={ref}
      className={cn(
        'flex h-12 w-full bg-transparent text-sm text-ink outline-none placeholder:text-ink3 disabled:cursor-not-allowed disabled:opacity-50 phone:text-base',
        className,
      )}
      {...props}
    />
  </div>
));
CommandInput.displayName = CommandPrimitive.Input.displayName;

const CommandList = React.forwardRef<
  React.ElementRef<typeof CommandPrimitive.List>,
  React.ComponentPropsWithoutRef<typeof CommandPrimitive.List>
>(({ className, ...props }, ref) => (
  <CommandPrimitive.List
    ref={ref}
    className={cn('max-h-[min(24rem,60dvh)] overflow-y-auto p-2', className)}
    {...props}
  />
));
CommandList.displayName = CommandPrimitive.List.displayName;

const CommandEmpty = React.forwardRef<
  React.ElementRef<typeof CommandPrimitive.Empty>,
  React.ComponentPropsWithoutRef<typeof CommandPrimitive.Empty>
>((props, ref) => (
  <CommandPrimitive.Empty
    ref={ref}
    className="py-6 text-center text-sm text-ink3"
    {...props}
  />
));
CommandEmpty.displayName = CommandPrimitive.Empty.displayName;

export const CommandGroup = React.forwardRef<
  React.ElementRef<typeof CommandPrimitive.Group>,
  React.ComponentPropsWithoutRef<typeof CommandPrimitive.Group>
>(({ className, ...props }, ref) => (
  <CommandPrimitive.Group
    ref={ref}
    className={cn(
      'overflow-hidden text-ink not-first:mt-1 not-first:border-t not-first:border-line not-first:pt-1 [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:font-semibold [&_[cmdk-group-heading]]:text-ink3',
      className,
    )}
    {...props}
  />
));
CommandGroup.displayName = CommandPrimitive.Group.displayName;

const CommandItem = React.forwardRef<
  React.ElementRef<typeof CommandPrimitive.Item>,
  React.ComponentPropsWithoutRef<typeof CommandPrimitive.Item>
>(({ className, ...props }, ref) => (
  <CommandPrimitive.Item
    ref={ref}
    className={cn(
      'flex cursor-pointer items-center justify-between gap-2 rounded-md px-2 py-2 text-sm text-ink outline-none select-none data-[selected=true]:bg-sunk data-[disabled=true]:pointer-events-none data-[disabled=true]:opacity-40 phone:min-h-11',
      className,
    )}
    {...props}
  />
));
CommandItem.displayName = CommandPrimitive.Item.displayName;

/** One target: its name (`code` for machine names) and what kind of thing it is. */
export function CommandEntry({
  name,
  code = false,
  hint,
  ...props
}: React.ComponentPropsWithoutRef<typeof CommandPrimitive.Item> & {
  name: string;
  code?: boolean;
  hint?: React.ReactNode;
}) {
  return (
    <CommandItem {...props}>
      <span className={cn('min-w-0 truncate', code && 'font-code')}>{name}</span>
      {hint && <span className="shrink-0 text-xs text-ink3">{hint}</span>}
    </CommandItem>
  );
}

/** Plain word search; the default fuzzy match puts "Vector query" first for "doctor". */
function matchesEveryWord(value: string, search: string) {
  const text = value.toLowerCase();
  return search.toLowerCase().split(/\s+/).every((word) => text.includes(word)) ? 1 : 0;
}

/** The Quick Open frame of both consoles; `children` are its groups. */
export function CommandDialog({
  open,
  onOpenChange,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  children: React.ReactNode;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        aria-describedby={undefined}
        className="top-[10dvh] translate-y-0 overflow-hidden p-0 [&>button]:hidden"
      >
        <DialogTitle className="sr-only">{t('quick_open.title')}</DialogTitle>
        <Command label={t('quick_open.placeholder')} filter={matchesEveryWord}>
          <CommandInput placeholder={t('quick_open.placeholder')} />
          <CommandList>
            <CommandEmpty>{t('quick_open.empty')}</CommandEmpty>
            {children}
          </CommandList>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
