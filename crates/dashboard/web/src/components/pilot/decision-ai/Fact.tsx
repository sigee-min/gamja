import type * as React from 'react';
import { cn } from '@/lib/utils';

/** One named fact inside a `dl`. */
export function Fact({
  label,
  className,
  children,
}: {
  label: string;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <dt className="text-xs text-ink3">{label}</dt>
      <dd className={cn('wrap-anywhere text-ink', className)}>{children}</dd>
    </div>
  );
}
