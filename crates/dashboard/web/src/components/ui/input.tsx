import * as React from 'react';
import { cn } from '@/lib/utils';

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, type = 'text', ...props }, ref) => (
  <input
    ref={ref}
    type={type}
    className={cn(
      'flex h-9 w-full rounded-md border border-control bg-card px-3 text-sm text-ink transition placeholder:text-ink3 disabled:cursor-not-allowed disabled:border-line disabled:bg-sunk disabled:text-ink3 aria-invalid:border-bad phone:h-11 phone:text-base',
      className,
    )}
    {...props}
  />
));
Input.displayName = 'Input';
