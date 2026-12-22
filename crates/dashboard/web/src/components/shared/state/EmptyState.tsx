import type * as React from 'react';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';

export interface EmptyStateProps {
  title?: string;
  description?: React.ReactNode;
  icon?: React.ComponentType<{ className?: string }>;
  action?: React.ReactNode;
  className?: string;
}

/** Explicit "loaded successfully, but nothing to show" state. */
export function EmptyState({ title, description, icon: Icon, action, className }: EmptyStateProps) {
  return (
    <div className={cn('flex flex-col items-center gap-1 px-4 py-8 text-center', className)}>
      {Icon && <Icon className="h-5 w-5 text-ink3" />}
      <div className="text-sm font-medium text-ink">{title ?? t('state.empty_title')}</div>
      {description && <div className="max-w-sm text-sm text-ink3">{description}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}
