import type { Resource } from '@/hooks/useResource';
import { StaleNotice } from './StaleNotice';
import { TableStateRow, type TableStateRowProps } from './TableStateRow';

/**
 * What a table says about its resource: the notice above it once a refresh of kept data has
 * failed, and the body row that stands in when it has no rows to show.
 */
export function resourceTableState<T>(
  { data, error, updatedAt, refreshing, reload }: Resource<T>,
  row: Pick<TableStateRowProps, 'colSpan' | 'emptyMessage'> & { subject: string },
) {
  const kept = data !== undefined;
  const onRetry = () => void reload();
  return {
    notice: kept && error && (
      <StaleNotice
        error={error}
        subject={row.subject}
        updatedAt={updatedAt}
        onRetry={onRetry}
        retrying={refreshing}
        className="m-3"
      />
    ),
    emptyRow: (
      <TableStateRow {...row} loading={!kept && refreshing} error={kept ? null : error} onRetry={onRetry} />
    ),
  };
}
