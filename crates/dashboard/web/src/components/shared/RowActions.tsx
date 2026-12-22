import { MoreHorizontal, type LucideIcon } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { IconButton } from '@/components/ui/icon-button';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';

export interface RowAction {
  /** Short verb shown in the tooltip or menu ("Mount", "Delete"). */
  label: string;
  icon: LucideIcon;
  onClick: () => void;
  /** Accessible name when the verb alone is ambiguous ("Delete bucket logs"). */
  ariaLabel?: string;
  disabled?: boolean;
  danger?: boolean;
}

export interface RowActionsProps {
  /** At most two everyday actions, shown as icon buttons. */
  inline?: RowAction[];
  /** Everything else, including destructive actions, behind a "More" menu. */
  menu?: RowAction[];
  /** Names the row for the menu trigger ("More actions for logs"). */
  rowLabel: string;
  className?: string;
}

/**
 * One table row's actions: a couple of icon buttons plus an overflow menu, so
 * action columns stay narrow and rows never stack text buttons.
 */
export function RowActions({ inline = [], menu = [], rowLabel, className }: RowActionsProps) {
  const visibleMenu = menu.filter(Boolean);
  return (
    <div className={cn('flex items-center justify-end gap-0.5', className)}>
      {inline.slice(0, 2).map((action) => (
        <IconButton
          key={action.label}
          icon={action.icon}
          label={action.label}
          aria-label={action.ariaLabel ?? action.label}
          disabled={action.disabled}
          onClick={action.onClick}
          className={action.danger ? 'hover:bg-bad-soft hover:text-bad' : undefined}
        />
      ))}
      {visibleMenu.length > 0 && (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <IconButton
              icon={MoreHorizontal}
              label={t('op.more_actions')}
              aria-label={`${t('op.more_actions')}: ${rowLabel}`}
            />
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="min-w-40">
            {visibleMenu.map((action) => {
              const Icon = action.icon;
              return (
                <DropdownMenuItem
                  key={action.label}
                  disabled={action.disabled}
                  aria-label={action.ariaLabel}
                  onSelect={action.onClick}
                  className={action.danger ? 'text-bad' : undefined}
                >
                  <Icon aria-hidden className="h-4 w-4 shrink-0" />
                  {action.label}
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </div>
  );
}
