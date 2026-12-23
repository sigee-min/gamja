import { useId, type ReactNode } from 'react';
import { cn } from '@/lib/utils';

interface FieldControlProps {
  id: string;
  'aria-labelledby': string;
  'aria-describedby'?: string;
  'aria-invalid'?: boolean;
}

export interface FormFieldProps {
  label: string;
  /** What is wrong with the value, for as long as it is. */
  error?: string | null;
  children: (control: FieldControlProps) => ReactNode;
  className?: string;
  labelClassName?: string;
}

export function FormField({ label, error, children, className, labelClassName }: FormFieldProps) {
  const id = useId();
  const labelId = `${id}-label`;
  const invalid = error ? { 'aria-describedby': `${id}-error`, 'aria-invalid': true } : {};

  return (
    <div className={cn('space-y-2', className)}>
      <label
        id={labelId}
        htmlFor={id}
        className={cn('block text-sm font-medium text-ink', labelClassName)}
      >
        {label}
      </label>
      {children({ id, 'aria-labelledby': labelId, ...invalid })}
      {error && (
        <p id={`${id}-error`} role="alert" className="text-sm text-bad">
          {error}
        </p>
      )}
    </div>
  );
}
