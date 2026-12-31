import * as React from 'react';
import { Command as CommandPrimitive } from 'cmdk';
import { Search } from 'lucide-react';
import { t, type TranslationKey } from '@/lib/i18n';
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

export interface CommandGroup {
  heading: TranslationKey;
  commands: {
    /** Unique within its group. */
    id: string;
    /** The text the search runs over. */
    value: string;
    name: string;
    /** The name is a machine name. */
    code?: boolean;
    /** What kind of thing it is. */
    hint?: React.ReactNode;
    run: () => void;
  }[];
}

/** Plain word search; the default fuzzy match puts "Vector query" first for "doctor". */
function matchesEveryWord(value: string, search: string) {
  const text = value.toLowerCase();
  return search.toLowerCase().split(/\s+/).every((word) => text.includes(word)) ? 1 : 0;
}

/** The Quick Open of both consoles; it closes before it runs the chosen command. */
export function CommandDialog({
  open,
  onOpenChange,
  groups,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  groups: CommandGroup[];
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
            {groups.map(
              ({ heading, commands }) =>
                commands.length > 0 && (
                  <CommandPrimitive.Group
                    key={heading}
                    heading={t(heading)}
                    className="overflow-hidden text-ink not-first:mt-1 not-first:border-t not-first:border-line not-first:pt-1 [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:font-semibold [&_[cmdk-group-heading]]:text-ink3"
                  >
                    {commands.map(({ id, value, name, code, hint, run }) => (
                      <CommandPrimitive.Item
                        key={id}
                        value={value}
                        onSelect={() => {
                          onOpenChange(false);
                          run();
                        }}
                        className="flex cursor-pointer items-center justify-between gap-2 rounded-md px-2 py-2 text-sm text-ink outline-none select-none data-[selected=true]:bg-sunk data-[disabled=true]:pointer-events-none data-[disabled=true]:opacity-40 phone:min-h-11"
                      >
                        <span className={cn('min-w-0 truncate', code && 'font-code')}>{name}</span>
                        {hint && <span className="shrink-0 text-xs text-ink3">{hint}</span>}
                      </CommandPrimitive.Item>
                    ))}
                  </CommandPrimitive.Group>
                ),
            )}
          </CommandList>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
