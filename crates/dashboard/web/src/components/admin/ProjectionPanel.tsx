import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import * as React from 'react';
import { Copy, Layers, Trash2 } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { formatProjectionSource } from '@/components/shared/ProjectionMountSection';
import { useCopyProjectionExportPath } from '@/components/shared/useProjectionMount';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { IconButton } from '@/components/ui/icon-button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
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
import { ApiError, deleteAdminProjection, listAdminProjections } from '@/lib/api';
import { useResource } from '@/hooks/useResource';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';

export interface ProjectionPanelProps {
  csrfToken: string;
  refreshSignal?: number;
}

export function ProjectionPanel({
  csrfToken,
  refreshSignal = 0,
}: ProjectionPanelProps) {
  const { toast } = useToast();
  const copyExportPath = useCopyProjectionExportPath();
  const { status, data, error, updatedAt, refreshing, reload } = useResource(
    (options) => listAdminProjections(undefined, options),
    [],
    { pollKey: refreshSignal },
  );
  const metadataReady = status === 'ready' && !refreshing;
  const subject = t('projections.title');
  const [kindFilter, setKindFilter] = React.useState<'all' | 's3_bucket' | 'oci_repository_tag'>('all');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const [busy, setBusy] = React.useState(false);

  const filtered = React.useMemo(
    () => data?.filter((p) => kindFilter === 'all' || p.source.kind === kindFilter) ?? [],
    [data, kindFilter],
  );
  const paged = paginateSlice(filtered, page, pageSize);

  async function handleUnmount(id: string) {
    if (busy || !metadataReady) return;
    setBusy(true);
    try {
      await deleteAdminProjection(id, csrfToken);
      toast(t('projections.toast_unmounted', { id }), 'success');
      await reload();
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('projections.toast_unmount_failed_status', { status: err.status })
          : t('projections.toast_unmount_failed'),
        'error',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader className="flex-wrap">
        <CardTitle className="flex items-center gap-2">
          <Layers className="h-4 w-4 text-muted" />
          <span>{t('projections.title')}</span>
        </CardTitle>
        <Select
          value={kindFilter}
          onValueChange={(v) => {
            setKindFilter(v as 'all' | 's3_bucket' | 'oci_repository_tag');
            setPage(1);
          }}
        >
          <SelectTrigger size="sm" className="w-[160px]" aria-label={t('projections.source_filter')}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('projections.all_sources')}</SelectItem>
            <SelectItem value="s3_bucket">{t('projections.s3_buckets')}</SelectItem>
            <SelectItem value="oci_repository_tag">{t('projections.oci_registry')}</SelectItem>
          </SelectContent>
        </Select>
      </CardHeader>

      <div className="overflow-hidden">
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
              <TableHead>{t('projections.id')}</TableHead>
              <TableHead>{t('projections.source')}</TableHead>
              <TableHead>{t('projections.export_path')}</TableHead>
              <TableHead>{t('projections.mode')}</TableHead>
              <TableHead>{t('projections.owner')}</TableHead>
              <TableHead>{t('projections.copied_bytes')}</TableHead>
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
                emptyMessage={t('projections.empty')}
                onRetry={() => void reload()}
              />
            ) : (
              paged.rows.map((p) => (
                <TableRow key={p.projection_id}>
                  <TableCell className="font-code font-semibold">{p.projection_id}</TableCell>
                  <TableCell className="font-code text-xs">
                    {formatProjectionSource(p.source)}
                  </TableCell>
                  <TableCell>
                    <div className="inline-flex items-center gap-1.5 font-code text-xs">
                      <span>{p.export_path}</span>
                      <IconButton
                        icon={Copy}
                        label={t('projections.copy_export')}
                        aria-label={t('projections.copy_export_label', { id: p.projection_id })}
                        onClick={() => copyExportPath(p.export_path)}
                      />
                    </div>
                  </TableCell>
                  <TableCell>
                    <StatusLabel
                      state={p.mode.kind === 'read_only' ? 'enabled' : 'active'}
                      label={
                        p.mode.kind === 'read_only'
                          ? 'ReadOnly'
                          : `COW (${p.mode.branch_id})`
                      }
                    />
                  </TableCell>
                  <TableCell className="font-code text-xs text-muted">
                    {p.rbac.owner_principal}
                  </TableCell>
                  <TableCell className="text-xs tabular-nums">
                    {byteText(p.copied_bytes)}
                  </TableCell>
                  <TableCell className="text-right">
                    <ActionConfirmation
                      action="projection"
                      params={{
                        id: p.projection_id,
                        path: p.export_path,
                        source: formatProjectionSource(p.source),
                      }}
                      disabled={busy || !metadataReady}
                      onConfirm={() => void handleUnmount(p.projection_id)}
                    >
                      {(ask) => (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="text-muted hover:text-danger-strong"
                          onClick={ask}
                          disabled={busy || !metadataReady}
                          aria-label={t('projections.unmount_label', { id: p.projection_id })}
                          icon={Trash2}
                        >
                          {t('projections.unmount')}
                        </Button>
                      )}
                    </ActionConfirmation>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={filtered.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('projections.admin_pagination')}
        />
      </div>
    </Card>
  );
}
