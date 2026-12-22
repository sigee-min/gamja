import { useId, type ReactNode } from 'react';
import { cn } from '@/lib/utils';

interface FieldControlProps {
  id: string;
  'aria-labelledby': string;
}

export interface FormFieldProps {
  label: string;
  children: (control: FieldControlProps) => ReactNode;
  className?: string;
  labelClassName?: string;
}

export function FormField({ label, children, className, labelClassName }: FormFieldProps) {
  const id = useId();
  const labelId = `${id}-label`;

  return (
    <div className={cn('space-y-2', className)}>
      <label
        id={labelId}
        htmlFor={id}
        className={cn('block text-sm font-medium text-ink', labelClassName)}
      >
        {label}
      </label>
      {children({ id, 'aria-labelledby': labelId })}
    </div>
  );
}
