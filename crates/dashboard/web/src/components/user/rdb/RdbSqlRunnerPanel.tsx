import { AlertTriangle, Play } from 'lucide-react';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Button } from '@/components/ui/button';
import type { RdbSqlRunnerResult } from '@/lib/types/rdb';
import { CellValue } from '@/views/user/browser/Cell';
import { BrowserError } from '@/views/user/browser/BrowserError';

export interface RdbSqlRunnerPanelProps {
  database: string;
  sql: string;
  running: boolean;
  disabled?: boolean;
  result: RdbSqlRunnerResult | null;
  error: Error | null;
  onChangeSql: (sql: string) => void;
  onRun: () => void;
}

export function RdbSqlRunnerPanel({
  database,
  sql,
  running,
  disabled = false,
  result,
  error,
  onChangeSql,
  onRun,
}: RdbSqlRunnerPanelProps) {
  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-line bg-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-medium text-ink">
            Read-only SQL runner · Database: <span className="font-code">{database}</span>
          </div>
          <div className="text-2xs text-ink-3">
            READ ONLY · 30 s timeout · max 1,000 rows or 1 MiB
          </div>
        </div>

        <label className="block space-y-1">
          <span className="sr-only">SQL query</span>
          <textarea
            aria-label="SQL query"
            rows={5}
            value={sql}
            onChange={(e) => onChangeSql(e.target.value)}
            placeholder="SELECT count(*) FROM public.items;"
            className="w-full rounded border border-line bg-canvas p-2.5 font-code text-xs text-ink focus:outline-none"
          />
        </label>

        <div className="flex items-center justify-end">
          <Button
            size="sm"
            variant="primary"
            icon={Play}
            loading={running}
            disabled={disabled || running || !sql.trim()}
            onClick={onRun}
          >
            Run query
          </Button>
        </div>
      </div>

      {error && <BrowserError error={error} />}

      {result?.truncated && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-lg border border-warn-line bg-warn-bg px-3.5 py-2.5 text-xs text-warn-strong"
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>
            {result.truncation_notice ??
              'Results truncated at 1,000 rows or 1 MiB limit; refine your query.'}
          </span>
        </div>
      )}

      {result && (
        <div className="rounded-lg border border-line bg-surface overflow-x-auto">
          <div className="border-b border-line px-4 py-2 text-xs text-ink-2">
            {result.row_count} {result.row_count === 1 ? 'row' : 'rows'} returned
          </div>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-line bg-canvas text-2xs uppercase text-ink-3">
              <tr>
                {result.columns.map((c) => (
                  <th key={c.name} className="px-3 py-2 font-code">
                    {c.name}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {result.rows.length > 0 ? (
                result.rows.map((row, rowIdx) => (
                  <tr key={rowIdx} className="hover:bg-canvas">
                    {row.map((cell, colIdx) => (
                      <td key={colIdx} className="px-3 py-1.5">
                        <CellValue value={cell} />
                      </td>
                    ))}
                  </tr>
                ))
              ) : (
                <TableEmptyRow
                  colSpan={Math.max(result.columns.length, 1)}
                  message="Query returned 0 rows."
                />
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
