import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import * as React from 'react';
import { ArrowLeft, RefreshCw, Trash2 } from 'lucide-react';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { EmptyState, ResourceView, SkeletonLines } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { CommandBlock } from '@/components/shared/CommandBlock';
import { Facts } from '@/components/user/Facts';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { Resource } from '@/hooks/useResource';
import { byteText, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, RegistryImage, RegistryQueryResponse } from '@/lib/types';
import { imageName } from './docker';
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
      <div className="flex min-w-0 flex-wrap items-center gap-2 text-sm">
        <Button variant="ghost" size="sm" className="-ml-3" onClick={() => onSelectRepo(null)} icon={ArrowLeft}>
          {t('user.registry', undefined, locale)}
        </Button>
        <span className="text-ink3">/</span>
        <Button variant="ghost" size="sm" className="font-code shrink py-1 text-left wrap-anywhere" onClick={onBackToRepo}>
          {selectedRepo}
        </Button>
        <span className="text-ink3">/</span>
        <h2 className="font-code font-semibold wrap-anywhere">{selectedRef}</h2>
      </div>
      <div className="flex items-center gap-2">
        <Button
          onClick={retry}
          disabled={manifestResource.refreshing}
          icon={RefreshCw}
        >
          {t('nav.refresh', undefined, locale)}
        </Button>
        {m && canDelete && (
          <Button
            className="border-bad text-bad hover:bg-bad-soft"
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
            className="rounded-md bg-warn-soft px-3 py-2 text-sm font-semibold text-warn"
          >
            {t('registry.manifest_partial', undefined, locale)}
          </div>
        )}
        <Card className="space-y-4 p-4 text-sm">
          {data?.endpoint && data.can_pull && !manifestResource.error ? (
            <CommandBlock
              label={t('userView.docker_pull_exact', undefined, locale)}
              text={`docker pull '${imageName(data.endpoint, selectedRepo, m.image.digest)}'`}
            />
          ) : (
            <p>
              {t(
                manifestResource.error
                  ? 'userView.docker_unconfirmed'
                  : data?.can_pull
                    ? 'userView.docker_no_address'
                    : 'userView.docker_no_pull',
                undefined,
                locale,
              )}
            </p>
          )}
          <Facts
            items={[
              [t('userView.image_size', undefined, locale), m.image_bytes == null ? '-' : byteText(m.image_bytes)],
              [t('userView.platforms', undefined, locale), m.platforms.map((p) => `${p.os}/${p.architecture}`).join(', ') || '-'],
              [t('user.col_created', undefined, locale), utcTimestamp(Date.parse(m.created ?? ''))],
              [t('registry.col_manifest_size', undefined, locale), byteText(m.image.manifest_bytes)],
              [t('registry.media_type', undefined, locale), m.image.media_type, true],
              [t('registry.digest', undefined, locale), m.image.digest, true],
            ]}
          />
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
                    <TableCell><Name>{layer.digest}</Name></TableCell>
                    <TableCell className="tabular-nums">
                      {byteText(layer.size)}
                    </TableCell>
                    <TableCell className="text-ink2">
                      <Name>{layer.media_type}</Name>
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
