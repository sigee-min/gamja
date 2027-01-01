import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { ArrowLeft, Layers, RefreshCw, Trash2 } from 'lucide-react';
import { Name } from '@/components/shared/Name';
import { CursorPaginationBar, cursorEmptyMessage } from '@/components/shared/PaginationBar';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { ConfirmationDialog } from '@/components/shared/ActionConfirmation';
import { CommandBlock } from '@/components/shared/CommandBlock';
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
import type { CursorResource } from '@/hooks/useCursorPage';
import { t } from '@/lib/i18n';
import type { Locale, RegistryImage, RegistryQueryResponse } from '@/lib/types';
import { dockerLogin, imageName } from './docker';

/** A digest is no tag: Docker can pull it, but not push to it. */
const TAG = /^\w[\w.-]{0,127}$/;

interface RepositoryImagesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedRepo: string;
  mode: 'tags' | 'manifests';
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
  const repoImagesData = imagesResource.data ?? null;
  const hasImages = repoImagesData !== null;

  const images = (repoImagesData?.items ?? []).filter(
    (x): x is RegistryImage => typeof x === 'object' && x !== null && 'reference' in x,
  );
  const manifests = mode === 'manifests';
  const sampleTag = images[0]?.reference || 'latest';
  const imagesSubject =
    manifests
      ? t('registry.tab_manifests', undefined, locale)
      : t('registry.tab_tags', undefined, locale);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2 text-sm">
          <Button variant="ghost" size="sm" className="-ml-3" onClick={() => onSelectRepo(null)} icon={ArrowLeft}>
            {t('user.registry', undefined, locale)}
          </Button>
          <span className="text-ink3">/</span>
          <h2 className="font-code font-semibold wrap-anywhere">{selectedRepo}</h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            onClick={() => onOpenMount(selectedRepo, sampleTag)}
            icon={Layers}
          >
            {t('projections.mount_action', undefined, locale)}
          </Button>
          <Button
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
              <TableHead>
                {t(manifests ? 'registry.media_type' : 'registry.digest', undefined, locale)}
              </TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {repoImagesData && repoImagesData.configured === false ? (
              <TableEmptyRow
                colSpan={3}
                message={t('empty.registry_unconfigured', undefined, locale)}
              />
            ) : images.length === 0 ? (
              <TableStateRow
                colSpan={3}
                subject={imagesSubject}
                loading={hasImages ? false : imagesResource.refreshing}
                error={hasImages ? null : imagesResource.error}
                emptyMessage={cursorEmptyMessage(
                  imagesResource.navigation,
                  t(
                    repoImagesData?.can_pull === false ? 'userView.images_denied' : 'empty.images',
                    undefined,
                    locale,
                  ),
                  locale,
                )}
                onRetry={() => void imagesResource.reload()}
              />
            ) : (
              images.map((img) => (
                <TableRow key={`${img.reference}-${img.digest}`}>
                  <TableCell className="font-medium">
                    <button
                      type="button"
                      onClick={() => onSelectRef(img.reference)}
                      className="font-code text-accent underline wrap-anywhere"
                    >
                      {img.reference}
                    </button>
                  </TableCell>
                  <TableCell className="text-ink2 xl:*:max-w-none!">
                    <Name>{manifests ? img.media_type : img.digest}</Name>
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

      {repoImagesData && repoImagesData.configured !== false && (
        <Card>
          <CardHeader>
            <CardTitle>{t('userView.docker_title', undefined, locale)}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4 text-sm">
            {imagesResource.error ? (
              <p>{t('userView.docker_unconfirmed', undefined, locale)}</p>
            ) : (
              <DockerCommands data={repoImagesData} repo={selectedRepo} images={images} locale={locale} />
            )}
          </CardContent>
        </Card>
      )}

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

      <ConfirmationDialog
        open={Boolean(deleteTarget)}
        onClose={() => onSetDeleteTarget(null)}
        title={t('registry.delete_ref_title', undefined, locale)}
        description={t(
          'registry.delete_ref_confirm',
          { ref: `${selectedRepo}:${deleteTarget?.reference ?? ''}` },
          locale,
        )}
        actionLabel={t('user.delete', undefined, locale)}
        locale={locale}
        onConfirm={onDeleteImage}
      />
    </div>
  );
}

/** One command for each thing the server allows here, and a sentence for each it does not. */
function DockerCommands({
  data: { endpoint, can_pull: canPull, can_push: canPush },
  repo,
  images,
  locale,
}: {
  data: RegistryQueryResponse;
  repo: string;
  images: RegistryImage[];
  locale: Locale;
}) {
  if (!endpoint) return <p>{t('userView.docker_no_address', undefined, locale)}</p>;
  if (!canPull && !canPush) return <p>{t('userView.docker_denied', undefined, locale)}</p>;
  const pullable = images[0]?.reference;
  // Whoever pushes names the tag. Without one in the list, use the tag that Docker itself uses.
  const pushTag = images.find((image) => TAG.test(image.reference))?.reference ?? 'latest';
  return (
    <>
      <CommandBlock
        label={t('userView.docker_login', undefined, locale)}
        text={dockerLogin(endpoint)}
      />
      {canPull && pullable ? (
        <CommandBlock
          label={t('userView.docker_pull', undefined, locale)}
          text={`docker pull '${imageName(endpoint, repo, pullable)}'`}
        />
      ) : (
        <p>{t(canPull ? 'userView.docker_no_image' : 'userView.docker_no_pull', undefined, locale)}</p>
      )}
      {canPush ? (
        <CommandBlock
          label={t('userView.docker_push', undefined, locale)}
          text={`docker push '${imageName(endpoint, repo, pushTag)}'`}
        />
      ) : (
        <p>{t('userView.docker_no_push', undefined, locale)}</p>
      )}
    </>
  );
}
