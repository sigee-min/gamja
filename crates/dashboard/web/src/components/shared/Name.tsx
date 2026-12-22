import * as React from 'react';
import { cn } from '@/lib/utils';

/*
 * The widths of a name, against the nearest `@container`. With the padding of its cell a name
 * takes at most 40%. The name of a row that fits in there stays whole, and the other columns
 * wrap first. A longer one takes the room that is left, 20% at least, in lines of like length.
 */
const NAME = 'font-code md:wrap-break-word md:max-w-(--share) [--share:calc(40cqw-1.75rem)]';
const ROW_NAME =
  'block text-balance md:min-w-[max(min(var(--name),(var(--share)-var(--name))*999),min(var(--name),20cqw))]';

/** A machine name in a table: it wraps after a separator, not inside a word. */
export function Name({ children, row = false }: { children: string; row?: boolean }) {
  const parts = children.match(/[/\-_.:]*[^/\-_.:]+[/\-_.:]*/g) ?? [children];
  return (
    <span
      className={cn(NAME, row ? ROW_NAME : 'inline-block align-bottom')}
      style={row ? ({ '--name': `${children.length + 0.5}ch` } as React.CSSProperties) : undefined}
    >
      {parts.map((part, index) => (
        <React.Fragment key={index}>
          {index > 0 && <wbr />}
          {part}
        </React.Fragment>
      ))}
    </span>
  );
}
