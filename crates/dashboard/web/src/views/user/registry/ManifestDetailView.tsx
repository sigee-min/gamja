import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import * as React from 'react';
import { ArrowLeft, RefreshCw, Trash2 } from 'lucide-react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { EmptyState, ResourceView, SkeletonLines } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { Resource } from '@/hooks/useResource';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, RegistryImage, RegistryQueryResponse } from '@/lib/types';
import { DeleteReferenceDialog } from './DeleteReferenceDialog';

interface ManifestDetailViewProps {
  locale: Locale;
  selectedRepo: string;
  selectedRef: string;
  manifestResource: Resource<RegistryQueryResponse | null>;
  deleteTarget: RegistryImage | null;
  onSelectRepo: (repo: string | null) => void;
  onBackToRepo: () => void;
  onSetDeleteTarget: (target: RegistryImage | null) => void;
  onDeleteImage: () => void;
}

export function ManifestDetailView({
  locale,
  selectedRepo,
  selectedRef,
  manifestResource,
  deleteTarget,
  onSelectRepo,
  onBackToRepo,
  onSetDeleteTarget,
  onDeleteImage,
}: ManifestDetailViewProps) {
  const [layerPage, setLayerPage] = React.useState(1);
  const [layerPageSize, setLayerPageSize] = React.useState(10);

  React.useEffect(() => {
    setLayerPage(1);
  }, [selectedRepo, selectedRef]);

  const data = manifestResource.data;
  const m = data?.manifest ?? null;
  const canDelete = Boolean(data?.can_delete);
  const subject = t('registry.image_manifest', undefined, locale);
  const retry = () => void manifestResource.reload();

  const header = (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-2 text-sm">
        <Button variant="secondary" size="sm" onClick={() => onSelectRepo(null)} icon={ArrowLeft}>
          {t('user.registry', undefined, locale)}
        </Button>
        <span className="text-ink3">/</span>
        <Button variant="secondary" size="sm" onClick={onBackToRepo}>
          {selectedRepo}
        </Button>
        <span className="text-ink3">/</span>
        <span className="font-code font-semibold text-ink">{selectedRef}</span>
      </div>
      <div className="flex items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          onClick={retry}
          disabled={manifestResource.refreshing}
          icon={RefreshCw}
        >
          {t('nav.refresh', undefined, locale)}
        </Button>
        {m && canDelete && (
          <Button
            variant="danger"
            size="sm"
            onClick={() => onSetDeleteTarget(m.image)}
            icon={Trash2}
          >
            {t('user.delete', undefined, locale)}
          </Button>
        )}
      </div>
    </div>
  );

  function renderManifest() {
    if (!m) {
      return (
        <EmptyState
          title={
            data?.configured === false
              ? t('empty.registry_unconfigured', undefined, locale)
              : t('empty.images', undefined, locale)
          }
        />
      );
    }

    const partial = m.manifest_truncated || m.descriptors_truncated === true;
    const pagedLayers = paginateSlice(m.layers, layerPage, layerPageSize);
    return (
      <>
        {partial && (
          <div
            role="status"
            className="rounded-lg border border-warn bg-warn-soft px-3 py-2 text-sm text-warn"
          >
            {t('registry.manifest_partial', undefined, locale)}
          </div>
        )}
        <Card>
          <CardHeader>
            <CardTitle>{subject}</CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
            <div>
              <div className="text-ink3">{t('registry.digest', undefined, locale)}</div>
              <div className="mt-0.5 break-all font-code text-ink">{m.image.digest}</div>
            </div>
            <div>
              <div className="text-ink3">{t('registry.media_type', undefined, locale)}</div>
              <div className="mt-0.5 font-code text-ink">{m.image.media_type}</div>
            </div>
            <div>
              <div className="text-ink3">{t('registry.image_manifest_size', undefined, locale)}</div>
              <div className="mt-0.5 tabular-nums text-ink">
                {m.image_bytes != null ? byteText(m.image_bytes) : '-'} / {byteText(m.image.manifest_bytes)}
              </div>
            </div>
            <div>
              <div className="text-ink3">{t('user.col_created', undefined, locale)}</div>
              <div className="mt-0.5 tabular-nums text-ink">{m.created || '-'}</div>
            </div>
          </CardContent>
        </Card>

        <Card className="overflow-hidden">
          <CardHeader>
            <CardTitle>
              {t(
                partial ? 'registry.layers_returned_count' : 'registry.layers_count',
                { count: m.layers.length },
                locale,
              )}
            </CardTitle>
          </CardHeader>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('registry.digest', undefined, locale)}</TableHead>
                <TableHead>{t('user.col_size', undefined, locale)}</TableHead>
                <TableHead>{t('registry.media_type', undefined, locale)}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedLayers.rows.length === 0 ? (
                <TableEmptyRow
                  colSpan={3}
                  message={t(partial ? 'empty.layers_returned' : 'empty.layers', undefined, locale)}
                />
              ) : (
                pagedLayers.rows.map((layer) => (
                  <TableRow key={layer.digest}>
                    <TableCell className="font-code text-sm">{layer.digest}</TableCell>
                    <TableCell className="text-sm tabular-nums">
                      {byteText(layer.size)}
                    </TableCell>
                    <TableCell className="font-code text-sm text-ink3">
                      {layer.media_type}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={m.layers.length}
            page={pagedLayers.window.page}
            pageSize={layerPageSize}
            onPageChange={setLayerPage}
            onPageSizeChange={setLayerPageSize}
            ariaLabel={t('registry.layers_pagination', undefined, locale)}
          />
        </Card>

        <DeleteReferenceDialog
          selectedRepo={selectedRepo}
          deleteTarget={deleteTarget}
          separator="@"
          locale={locale}
          onClose={() => onSetDeleteTarget(null)}
          onConfirm={onDeleteImage}
        />
      </>
    );
  }

  return (
    <div className="space-y-4">
      {header}
      <ResourceView
        resource={manifestResource}
        subject={subject}
        loading={<SkeletonLines lines={5} />}
      >
        {renderManifest}
      </ResourceView>
    </div>
  );
}
