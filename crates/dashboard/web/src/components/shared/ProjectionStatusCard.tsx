import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Copy, FolderTree, Layers, Trash2 } from 'lucide-react';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { IconButton } from '@/components/ui/icon-button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { byteText } from '@/lib/format';
import type { Resource } from '@/hooks/useResource';
import { t } from '@/lib/i18n';
import type { Locale, ProjectionRef, UserEndpointsResponse } from '@/lib/types';
import { formatProjectionSource } from './useProjectionMount';

export interface ProjectionStatusCardProps {
  locale: Locale;
  resource: Resource<ProjectionRef[]>;
  endpointHints: Resource<UserEndpointsResponse>;
  page: number;
  pageSize: number;
  busy: boolean;
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
  onUnmount: (projectionId: string) => void;
  /** Shown when the host page mounts its own target from this card. */
  onMount?: () => void;
}

export function ProjectionStatusCard({
  locale,
  resource,
  endpointHints,
  page,
  pageSize,
  busy,
  onPageChange,
  onPageSizeChange,
  onUnmount,
  onMount,
}: ProjectionStatusCardProps) {
  const { data, error, updatedAt, refreshing, reload } = resource;
  const projections = data ?? [];
  const endpoints = endpointHints.data;
  const { copy } = useCopyToClipboard();
  const paged = paginateSlice(projections, page, pageSize);
  const subject = t('projections.title', undefined, locale);

  return (
    <Card tabIndex={-1} className="overflow-hidden">
      <CardHeader className="flex-wrap">
        <CardTitle className="flex items-center gap-2">
          <Layers className="h-4 w-4 text-ink3" />
          <span>{t('projections.title', undefined, locale)}</span>
        </CardTitle>
        <div className="flex flex-wrap items-center gap-3 wrap-anywhere">
          <span className="flex items-center gap-2 font-code text-xs text-ink3">
            {endpoints?.nfs && <span>NFS: {endpoints.nfs}</span>}
            {endpoints?.webdav && <span>WebDAV: {endpoints.webdav}</span>}
          </span>
          {onMount && (
            <Button variant="secondary" size="sm" onClick={onMount} disabled={busy} icon={Layers}>
              {t('projections.mount_action', undefined, locale)}
            </Button>
          )}
        </div>
      </CardHeader>

      {endpointHints.error && (
        <StaleNotice
          error={endpointHints.error}
          subject={t('credentials.service_endpoints', undefined, locale)}
          updatedAt={endpointHints.updatedAt}
          onRetry={() => void endpointHints.reload()}
          retrying={endpointHints.refreshing}
          className="m-3"
        />
      )}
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
      <Table aria-label={subject}>
        <TableHeader>
          <TableRow>
            <TableHead>{t('projections.id', undefined, locale)}</TableHead>
            <TableHead>{t('projections.source', undefined, locale)}</TableHead>
            <TableHead>{t('projections.export_path', undefined, locale)}</TableHead>
            <TableHead>{t('projections.mode', undefined, locale)}</TableHead>
            <TableHead>{t('projections.copied_bytes', undefined, locale)}</TableHead>
            <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableStateRow
              colSpan={6}
              subject={subject}
              loading={data === undefined && refreshing}
              error={data === undefined ? error : null}
              emptyMessage={t('projections.empty', undefined, locale)}
              onRetry={() => void reload()}
            />
          ) : (
            paged.rows.map((p) => (
              <TableRow key={p.projection_id}>
                <TableCell className="font-code text-sm font-semibold">
                  {p.projection_id}
                </TableCell>
                <TableCell className="font-code text-sm text-ink3">
                  {formatProjectionSource(p.source)}
                </TableCell>
                <TableCell>
                  <div className="inline-flex items-center gap-2 font-code text-sm text-ink">
                    <FolderTree className="h-3.5 w-3.5 text-ink3" />
                    <span>{p.export_path}</span>
                    <IconButton
                      icon={Copy}
                      label={t('projections.copy_export', undefined, locale)}
                      aria-label={t('projections.copy_export_label', { id: p.projection_id }, locale)}
                      onClick={() => void copy(p.export_path)}
                    />
                  </div>
                </TableCell>
                <TableCell>
                  <StatusLabel
                    state={p.mode.kind === 'read_only' ? 'enabled' : 'active'}
                    label={
                      p.mode.kind === 'read_only' ? 'ReadOnly' : `COW (${p.mode.branch_id})`
                    }
                  />
                </TableCell>
                <TableCell className="text-sm tabular-nums">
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
                    disabled={busy || resource.status !== 'ready' || refreshing}
                    onConfirm={() => onUnmount(p.projection_id)}
                  >
                    {(ask) => (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-ink3 hover:text-bad"
                        onClick={ask}
                        disabled={busy || resource.status !== 'ready' || refreshing}
                        aria-label={`${t('projections.unmount', undefined, locale)} ${p.projection_id}`}
                        icon={Trash2}
                      >
                        {t('projections.unmount', undefined, locale)}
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
        total={projections.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        ariaLabel={t('projections.pagination', undefined, locale)}
      />
    </Card>
  );
}
