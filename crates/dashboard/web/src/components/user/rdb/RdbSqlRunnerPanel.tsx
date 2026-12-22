import { Play } from 'lucide-react';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { FormField } from '@/components/shared/FormField';
import { Button } from '@/components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { RdbSqlRunnerResult } from '@/lib/types/rdb';
import { CellValue } from '@/views/user/browser/Cell';
import { BrowserError } from '@/views/user/browser/BrowserError';

export interface RdbSqlRunnerPanelProps {
  database: string;
  sql: string;
  running: boolean;
  result: RdbSqlRunnerResult | null;
  error: Error | null;
  onChangeSql: (sql: string) => void;
  onRun: () => void;
}

export function RdbSqlRunnerPanel({
  database,
  sql,
  running,
  result,
  error,
  onChangeSql,
  onRun,
}: RdbSqlRunnerPanelProps) {
  return (
    <div className="mt-3 space-y-3">
      <FormField label={t('userView.sql_query', { database })}>
        {(field) => (
          <textarea
            {...field}
            rows={5}
            value={sql}
            onChange={(e) => onChangeSql(e.target.value)}
            placeholder="SELECT count(*) FROM public.items;"
            className="font-code w-full rounded-md border border-control bg-card p-3 text-sm phone:text-base"
          />
        )}
      </FormField>
      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          icon={Play}
          loading={running}
          disabled={!sql.trim()}
          onClick={onRun}
        >
          {t('userView.sql_run')}
        </Button>
        <span className="text-ink3">{t('userView.sql_limits')}</span>
      </div>

      {error && <BrowserError error={error} />}
      {result?.truncated && (
        <p role="status" className="rounded-md bg-warn-soft px-3 py-2 font-semibold text-warn">
          {result.truncation_notice ?? t('userView.sql_truncated')}
        </p>
      )}
      {result && (
        <div className="border-y border-line">
          <p className="py-2 text-ink2" role="status">
            {t(result.row_count === 1 ? 'userView.sql_row' : 'userView.sql_rows', { count: number(result.row_count) })}
          </p>
          <Table aria-label={t('userView.sql_result')}>
            <TableHeader>
              <TableRow>
                {result.columns.map((c) => (
                  <TableHead key={c.name} className="text-ink">{c.name}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {result.rows.length > 0 ? (
                result.rows.map((row, rowIdx) => (
                  <TableRow key={rowIdx}>
                    {row.map((cell, colIdx) => (
                      <TableCell key={colIdx}>
                        <CellValue value={cell} />
                      </TableCell>
                    ))}
                  </TableRow>
                ))
              ) : (
                <TableEmptyRow colSpan={Math.max(result.columns.length, 1)} message={t('userView.sql_empty')} />
              )}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}
