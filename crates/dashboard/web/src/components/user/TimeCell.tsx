import { TableCell } from '@/components/ui/table';
import { utcTimestamp } from '@/lib/format';

/** A time in a table of long names: below 1280 px its clock may move under its date. */
export function TimeCell({ ms }: { ms: number }) {
  const [date, clock] = utcTimestamp(ms).split(/ (.+)/, 2);
  return (
    <TableCell className="tabular-nums max-xl:whitespace-normal!">
      <span className="whitespace-nowrap">{date}</span>{' '}
      <span className="whitespace-nowrap">{clock}</span>
    </TableCell>
  );
}
