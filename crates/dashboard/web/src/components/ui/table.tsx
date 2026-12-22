import * as React from 'react';
import { cn } from '@/lib/utils';

/** Tells each cell its role: the name of the row, its actions, or a value (see `.table-list`). */
function describeCells(table: HTMLTableElement) {
  const heads = [...(table.tHead?.rows[0]?.cells ?? [])];
  const labels = heads.map((head) => head.textContent?.trim());
  for (const body of table.tBodies) {
    for (const { cells } of body.rows) {
      [...cells].forEach((cell, index) => {
        const actions = index > 0 && index === cells.length - 1 && !!cell.querySelector('button, a');
        cell.toggleAttribute('data-title', index === 0);
        cell.toggleAttribute('data-actions', actions);
        const label = index > 0 && !actions && cells.length === labels.length && labels[index];
        if (label) cell.dataset.label = label;
        else delete cell.dataset.label;
      });
    }
  }
  heads.at(-1)?.toggleAttribute('data-actions', !!table.querySelector('td[data-actions]'));
}

export const Table = React.forwardRef<
  HTMLTableElement,
  React.TableHTMLAttributes<HTMLTableElement>
>(({ className, 'aria-label': label, ...props }, ref) => {
  const tableRef = React.useRef<HTMLTableElement>(null);
  React.useImperativeHandle(ref, () => tableRef.current!);
  React.useLayoutEffect(() => {
    if (tableRef.current) describeCells(tableRef.current);
  });
  return (
    <div
      className="w-full overflow-x-auto"
      {...(label && { role: 'region', 'aria-label': label, tabIndex: 0 })}
    >
      {/* Explicit roles: the phone list changes `display`, which would drop the native ones. */}
      <table
        ref={tableRef}
        role="table"
        aria-label={label}
        className={cn('table-list w-full border-collapse text-left text-sm', className)}
        {...props}
      />
    </div>
  );
});
Table.displayName = 'Table';

export const TableHeader = React.forwardRef<
  HTMLTableSectionElement,
  React.HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <thead ref={ref} role="rowgroup" className={cn('border-b border-line bg-sunk', className)} {...props} />
));
TableHeader.displayName = 'TableHeader';

export const TableBody = React.forwardRef<
  HTMLTableSectionElement,
  React.HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <tbody ref={ref} role="rowgroup" className={cn('divide-y divide-line', className)} {...props} />
));
TableBody.displayName = 'TableBody';

export const TableRow = React.forwardRef<
  HTMLTableRowElement,
  React.HTMLAttributes<HTMLTableRowElement>
>(({ className, ...props }, ref) => (
  <tr
    ref={ref}
    role="row"
    className={cn('transition hover:bg-bg', className)}
    {...props}
  />
));
TableRow.displayName = 'TableRow';

export const TableHead = React.forwardRef<
  HTMLTableCellElement,
  React.ThHTMLAttributes<HTMLTableCellElement>
>(({ className, ...props }, ref) => (
  <th
    ref={ref}
    role="columnheader"
    className={cn(
      'h-9 px-3 text-left first:pl-4 last:pr-4 align-middle text-xs font-medium whitespace-nowrap text-ink3',
      className,
    )}
    {...props}
  />
));
TableHead.displayName = 'TableHead';

export const TableCell = React.forwardRef<
  HTMLTableCellElement,
  React.TdHTMLAttributes<HTMLTableCellElement>
>(({ className, ...props }, ref) => (
  <td ref={ref} role="cell" className={cn('px-3 py-2 align-middle first:pl-4 last:pr-4', className)} {...props} />
));
TableCell.displayName = 'TableCell';
