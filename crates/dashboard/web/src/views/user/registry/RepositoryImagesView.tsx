import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { ArrowLeft, ChevronRight, Copy, Layers, RefreshCw, Trash2 } from 'lucide-react';
import { CursorPaginationBar, cursorEmptyMessage } from '@/components/shared/PaginationBar';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { useToast } from '@/components/shared/notifications';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { IconButton } from '@/components/ui/icon-button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import type { CursorResource } from '@/hooks/useCursorPage';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, RegistryImage, RegistryQueryResponse } from '@/lib/types';
import { DeleteReferenceDialog } from './DeleteReferenceDialog';

interface RepositoryImagesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedRepo: string;
  mode: 'tags' | 'manifests';
  repoData: RegistryQueryResponse | null;
  imagesResource: CursorResource<RegistryQueryResponse>;
  deleteTarget: RegistryImage | null;
  mountOpen: boolean;
  mountTargetRepo: string | null;
  mountTargetRef: string;
  onSelectRepo: (repo: string | null) => void;
  onModeChange: (mode: 'tags' | 'manifests') => void;
  onSelectRef: (ref: string) => void;
  onOpenMount: (repo: string, sampleTag: string) => void;
  onMountOpenChange: (open: boolean) => void;
  onSetDeleteTarget: (target: RegistryImage | null) => void;
  onDeleteImage: () => void;
}

export function RepositoryImagesView({
  csrfToken,
  locale,
  selectedRepo,
  mode,
  repoData,
  imagesResource,
  deleteTarget,
  mountOpen,
  mountTargetRepo,
  mountTargetRef,
  onSelectRepo,
  onModeChange,
  onSelectRef,
  onOpenMount,
  onMountOpenChange,
  onSetDeleteTarget,
  onDeleteImage,
}: RepositoryImagesViewProps) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();

  const repoImagesData = imagesResource.data ?? null;
  const hasImages = repoImagesData !== null;

  const images = (repoImagesData?.items ?? []).filter(
    (x): x is RegistryImage => typeof x === 'object' && x !== null && 'reference' in x,
  );
  const registryHost = (repoImagesData?.endpoint || repoData?.endpoint || 'registry.local').replace(
    /^https?:\/\//,
    '',
  );
  const sampleTag = images[0]?.reference || 'latest';
  const dockerLoginCmd = `echo "$OIDC_TOKEN" | docker login '${registryHost}' -u oauth2 --password-stdin`;
  const dockerPullCmd = `docker pull '${registryHost}/${selectedRepo}:${sampleTag}'`;
  const dockerPushCmd = `docker push '${registryHost}/${selectedRepo}:${sampleTag}'`;
  const imagesSubject =
    mode === 'manifests'
      ? t('registry.tab_manifests', undefined, locale)
      : t('registry.tab_tags', undefined, locale);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm">
          <Button variant="secondary" size="sm" onClick={() => onSelectRepo(null)} icon={ArrowLeft}>
            {t('user.registry', undefined, locale)}
          </Button>
          <span className="text-ink3">/</span>
          <span className="font-code font-semibold text-ink">{selectedRepo}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => onOpenMount(selectedRepo, sampleTag)}
            icon={Layers}
          >
            {t('projections.mount_action', undefined, locale)}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void imagesResource.reload()}
            disabled={imagesResource.refreshing}
            icon={RefreshCw}
          >
            {t('nav.refresh', undefined, locale)}
          </Button>
        </div>
      </div>

      {hasImages && imagesResource.error && (
        <StaleNotice
          error={imagesResource.error}
          subject={imagesSubject}
          updatedAt={imagesResource.updatedAt}
          onRetry={() => void imagesResource.reload()}
          retrying={imagesResource.refreshing}
        />
      )}

      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <Tabs value={mode} onValueChange={(v) => onModeChange(v === 'manifests' ? 'manifests' : 'tags')}>
            <TabsList>
              <TabsTrigger value="tags">{t('registry.tab_tags', undefined, locale)}</TabsTrigger>
              <TabsTrigger value="manifests">{t('registry.tab_manifests', undefined, locale)}</TabsTrigger>
            </TabsList>
          </Tabs>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('registry.col_reference', undefined, locale)}</TableHead>
              <TableHead>{t('registry.digest', undefined, locale)}</TableHead>
              <TableHead>{t('registry.media_type', undefined, locale)}</TableHead>
              <TableHead>{t('registry.col_manifest_size', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {repoImagesData && repoImagesData.configured === false ? (
              <TableEmptyRow
                colSpan={5}
                message={t('empty.registry_unconfigured', undefined, locale)}
              />
            ) : images.length === 0 ? (
              <TableStateRow
                colSpan={5}
                subject={imagesSubject}
                loading={hasImages ? false : imagesResource.refreshing}
                error={hasImages ? null : imagesResource.error}
                emptyMessage={cursorEmptyMessage(
                  imagesResource.navigation,
                  t('empty.images', undefined, locale),
                  locale,
                )}
                onRetry={() => void imagesResource.reload()}
              />
            ) : (
              images.map((img) => (
                <TableRow key={`${img.reference}-${img.digest}`}>
                  <TableCell>
                    <button
                      type="button"
                      onClick={() => onSelectRef(img.reference)}
                      className="inline-flex items-center gap-2 font-code text-sm font-medium text-ink hover:underline"
                    >
                      <span>{img.reference}</span>
                      <ChevronRight className="h-3.5 w-3.5 text-ink3" />
                    </button>
                  </TableCell>
                  <TableCell className="max-w-[200px] truncate font-code text-sm text-ink3">
                    {img.digest}
                  </TableCell>
                  <TableCell className="font-code text-sm text-ink3">
                    {img.media_type}
                  </TableCell>
                  <TableCell className="text-sm tabular-nums">
                    {byteText(img.manifest_bytes)}
                  </TableCell>
                  <TableCell className="text-right">
                    {repoImagesData?.can_delete && (
                      <IconButton
                        icon={Trash2}
                        label={t('user.delete', undefined, locale)}
                        aria-label={t('registry.delete_ref_aria', { ref: img.reference }, locale)}
                        onClick={() => onSetDeleteTarget(img)}
                        className="hover:bg-bad-soft hover:text-bad"
                      />
                    )}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>

        <CursorPaginationBar
          navigation={imagesResource.navigation}
          locale={locale}
          ariaLabel={t('registry.images_pagination', undefined, locale)}
        />
      </Card>

      <ProjectionMountSection
        csrfToken={csrfToken}
        locale={locale}
        sourceKind="oci_repository_tag"
        defaultTarget={{
          kind: 'oci_repository_tag',
          bucketOrRepo: mountTargetRepo ?? selectedRepo,
          prefixOrRef: mountTargetRef || sampleTag,
        }}
        mountOpen={mountOpen}
        onMountOpenChange={onMountOpenChange}
      />

      <Card>
        <CardHeader>
          <CardTitle>{t('registry.docker_snippets', undefined, locale)}</CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          {[
            { id: 'login', label: t('registry.docker_login', undefined, locale), cmd: dockerLoginCmd },
            { id: 'pull', label: t('registry.docker_pull', undefined, locale), cmd: dockerPullCmd },
            { id: 'push', label: t('registry.docker_push', undefined, locale), cmd: dockerPushCmd },
          ].map((item) => (
            <div
              key={item.id}
              className="flex flex-col justify-between gap-2 rounded-lg border border-line bg-bg p-3"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-ink3">{item.label}</span>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    void copy(item.cmd, {
                      onSuccess: () =>
                        toast(t('registry.docker_copied', { cmd: item.id }, locale)),
                    })
                  }
                  icon={Copy}
                >
                  {t('user.copy', undefined, locale)}
                </Button>
              </div>
              <pre className="overflow-x-auto font-code text-xs text-ink">
                {item.cmd}
              </pre>
            </div>
          ))}
        </CardContent>
      </Card>

      <DeleteReferenceDialog
        selectedRepo={selectedRepo}
        deleteTarget={deleteTarget}
        separator=":"
        locale={locale}
        onClose={() => onSetDeleteTarget(null)}
        onConfirm={onDeleteImage}
      />
    </div>
  );
}
