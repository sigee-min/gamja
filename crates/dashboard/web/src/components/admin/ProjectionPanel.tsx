import { StaleNotice, TableStateRow } from '@/components/shared/state';
import * as React from 'react';
import { formatProjectionSource, ProjectionCopyButton, ProjectionUnmountButton } from '@/components/shared/ProjectionControls';
import { Name } from '@/components/shared/Name';
import { PaginationBar, useSlicePagination } from '@/components/shared/PaginationBar';
import { Card, CardHeader } from '@/components/ui/card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useNotifiedAction } from '@/hooks/useAsyncAction';
import { deleteAdminProjection, listAdminProjections } from '@/lib/api';
import { useResource } from '@/hooks/useResource';
import { byteText, number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';

export interface ProjectionPanelProps {
  csrfToken: string;
  refreshSignal?: number;
}

export function ProjectionPanel({ csrfToken, refreshSignal = 0 }: ProjectionPanelProps) {
  const { loading: busy, run, done } = useNotifiedAction();
  const { status, data, error, updatedAt, refreshing, reload } = useResource(
    (options) => listAdminProjections(undefined, options),
    [],
    { pollKey: refreshSignal },
  );
  const subject = t('adminDataView.projections.subject');
  const [kindFilter, setKindFilter] = React.useState<'all' | 's3_bucket' | 'oci_repository_tag'>(
    'all',
  );

  const filtered = React.useMemo(
    () => data?.filter((p) => kindFilter === 'all' || p.source.kind === kindFilter) ?? [],
    [data, kindFilter],
  );
  const paged = useSlicePagination(filtered, 10);

  async function handleUnmount(id: string) {
    const operation = { action: t('confirm.projection_action'), target: id };
    await run(operation, async () => {
      await deleteAdminProjection(id, csrfToken);
      done(operation);
      await reload();
    });
  }

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <Select
          value={kindFilter}
          onValueChange={(v) => {
            setKindFilter(v as 'all' | 's3_bucket' | 'oci_repository_tag');
            paged.resetPage();
          }}
        >
          <SelectTrigger className="w-44" aria-label={t('adminDataView.projections.filter')}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('adminDataView.projections.all')}</SelectItem>
            <SelectItem value="s3_bucket">{t('adminDataView.kind.bucket')}</SelectItem>
            <SelectItem value="oci_repository_tag">{t('adminDataView.kind.registry')}</SelectItem>
          </SelectContent>
        </Select>
      </CardHeader>

      {data !== undefined && error && (
        <StaleNotice
          error={error}
          subject={subject}
          updatedAt={updatedAt}
          onRetry={() => void reload()}
          retrying={refreshing}
          className="m-3"
        />
      )}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('adminDataView.projections.col_path')}</TableHead>
            <TableHead>{t('adminDataView.projections.col_source')}</TableHead>
            <TableHead>{t('adminDataView.projections.col_access')}</TableHead>
            <TableHead>{t('adminDataView.projections.col_owner')}</TableHead>
            <TableHead>{t('adminDataView.projections.col_size')}</TableHead>
            <TableHead>{t('adminDataView.projections.col_mounted')}</TableHead>
            <TableHead className="text-right">{t('common.action')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableStateRow
              colSpan={7}
              subject={subject}
              loading={data === undefined && refreshing}
              error={data === undefined ? error : null}
              emptyMessage={t(
                data?.length
                  ? 'adminDataView.projections.empty_kind'
                  : 'adminDataView.projections.empty',
              )}
              onRetry={() => void reload()}
            />
          ) : (
            paged.rows.map((p) => (
              <TableRow key={p.projection_id}>
                <TableCell>
                  <div className="flex items-center gap-1 font-semibold">
                    <Name row>{p.export_path}</Name>
                    <ProjectionCopyButton projection={p} />
                  </div>
                  <div className="text-xs text-ink3">
                    <Name>{p.projection_id}</Name>
                  </div>
                </TableCell>
                <TableCell>
                  <Name>{formatProjectionSource(p.source)}</Name>
                </TableCell>
                <TableCell className="wrap-anywhere">
                  {p.mode.kind === 'read_only'
                    ? t('adminDataView.projections.read_only')
                    : t('adminDataView.projections.writes_to', { id: p.mode.branch_id })}
                </TableCell>
                <TableCell>
                  <Name>{p.rbac.owner_principal}</Name>
                </TableCell>
                <TableCell>
                  <div className="whitespace-nowrap tabular-nums">{byteText(p.total_bytes)}</div>
                  <div className="text-xs tabular-nums text-ink3 @5xl:whitespace-nowrap">
                    {t('adminDataView.projections.files', {
                      n: number(p.file_count),
                      copied: byteText(p.copied_bytes).replace(' ', '\u00a0'),
                    })}
                  </div>
                </TableCell>
                <TableCell className="min-w-26">{utcTimestamp(p.created_at_ms)}</TableCell>
                <TableCell className="text-right">
                  <ProjectionUnmountButton
                    projection={p}
                    resource={{ status, refreshing }}
                    busy={busy}
                    aria-label={t('projections.unmount_label', { id: p.projection_id })}
                    onUnmount={(id) => void handleUnmount(id)}
                  />
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
      <PaginationBar {...paged.barProps} ariaLabel={t('adminDataView.projections.pages')} />
    </Card>
  );
}
