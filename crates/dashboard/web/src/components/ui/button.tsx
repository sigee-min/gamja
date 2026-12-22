import * as React from 'react';
import { Loader2, type LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
export type ButtonSize = 'sm' | 'md' | 'icon' | 'icon-sm';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Leading icon. The button owns its size so every action lines up. */
  icon?: LucideIcon;
  /** Busy state: spinner in place of the icon, disabled, label unchanged. */
  loading?: boolean;
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary: 'border-transparent bg-action text-onaction hover:bg-action/88',
  secondary: 'border-control bg-card text-ink hover:bg-sunk',
  ghost: 'border-transparent text-ink2 hover:bg-sunk hover:text-ink',
  danger: 'border-transparent bg-bad text-onaction hover:bg-bad/88',
};

const SIZE_CLASSES: Record<ButtonSize, string> = {
  sm: 'min-h-8 px-3 phone:min-h-11',
  md: 'min-h-9 px-3 phone:min-h-11',
  icon: 'h-9 w-9 phone:h-11 phone:w-11',
  'icon-sm': 'h-8 w-8 phone:h-11 phone:w-11',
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
        'inline-flex shrink-0 items-center justify-center gap-2 rounded-md border text-sm font-medium transition disabled:pointer-events-none disabled:border-line disabled:bg-sunk disabled:text-ink3',
        VARIANT_CLASSES[variant],
        SIZE_CLASSES[size],
        className,
      )}
      {...props}
    >
      {loading ? (
        <Loader2 aria-hidden className="h-4 w-4 shrink-0 animate-spin" />
      ) : (
        Icon && <Icon aria-hidden className="h-4 w-4 shrink-0" />
      )}
      {children}
    </button>
  ),
);
Button.displayName = 'Button';
