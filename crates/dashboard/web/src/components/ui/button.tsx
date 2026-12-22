import * as React from 'react';
import { Loader2, type LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';

export type ButtonVariant = 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger' | 'rail';
export type ButtonSize = 'sm' | 'md' | 'lg' | 'icon' | 'icon-sm';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Leading icon. The button owns its size so every action lines up. */
  icon?: LucideIcon;
  /** Busy state: spinner in place of the icon, disabled, label unchanged. */
  loading?: boolean;
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    'bg-ink text-onaction border border-ink hover:bg-ink hover:border-ink',
  secondary:
    'bg-card text-ink border border-line hover:bg-sunk hover:border-control',
  outline:
    'bg-transparent text-ink border border-control hover:bg-sunk',
  ghost:
    'bg-transparent text-ink3 border border-transparent hover:bg-sunk hover:text-ink',
  danger:
    'bg-bad text-onaction border border-bad hover:bg-bad hover:border-bad',
  rail:
    'bg-line text-ink border border-line hover:bg-line',
};

const SIZE_CLASSES: Record<ButtonSize, string> = {
  sm: 'h-7 px-3 text-sm rounded-md',
  md: 'h-8 px-3 text-sm font-medium rounded-lg',
  lg: 'h-9 px-4 text-sm font-medium rounded-lg',
  icon: 'h-8 w-8 p-0 rounded-lg',
  'icon-sm': 'h-7 w-7 p-0 rounded-md',
};

const ICON_CLASSES: Record<ButtonSize, string> = {
  sm: 'h-3.5 w-3.5',
  md: 'h-3.5 w-3.5',
  lg: 'h-4 w-4',
  icon: 'h-4 w-4',
  'icon-sm': 'h-3.5 w-3.5',
};

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  (
    {
      className,
      variant = 'secondary',
      size = 'md',
      type = 'button',
      icon: Icon,
      loading = false,
      disabled,
      children,
      ...props
    },
    ref,
  ) => (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn(
        'inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap font-medium transition disabled:pointer-events-none disabled:opacity-50',
        VARIANT_CLASSES[variant],
        SIZE_CLASSES[size],
        className,
      )}
      {...props}
    >
      {loading ? (
        <Loader2 aria-hidden className={cn('shrink-0 animate-spin', ICON_CLASSES[size])} />
      ) : (
        Icon && <Icon aria-hidden className={cn('shrink-0', ICON_CLASSES[size])} />
      )}
      {children}
    </button>
  ),
);
Button.displayName = 'Button';
