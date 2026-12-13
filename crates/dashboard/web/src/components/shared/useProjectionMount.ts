import * as React from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { useResource } from '@/hooks/useResource';
import {
  ApiError,
  createUserProjection,
  deleteUserProjection,
  getUserEndpoints,
  listUserProjections,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type { Locale, ProjectionMode, ProjectionSource } from '@/lib/types';

export interface ProjectionMountTarget {
  kind: 's3_bucket' | 'oci_repository_tag';
  bucketOrRepo: string;
  prefixOrRef: string;
}

function projectionKey(kind: ProjectionMountTarget['kind'], target: string): string {
  return JSON.stringify([kind, target]);
}

function projectionTarget(source: ProjectionSource): string {
  return source.kind === 's3_bucket' ? source.bucket : source.repository;
}

function affectsProjectionKey(source: ProjectionSource) {
  const all = projectionKey(source.kind, '');
  const target = projectionKey(source.kind, projectionTarget(source));
  return (key: string | undefined) => key === all || key === target;
}

function sanitizeId(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return (cleaned || 'view').slice(0, 64);
}

export function formatProjectionSource(source: ProjectionSource): string {
  if (source.kind === 's3_bucket') {
    return source.prefix ? `s3://${source.bucket}/${source.prefix}` : `s3://${source.bucket}`;
  }
  return `oci://${source.repository}:${source.reference}`;
}

export function useCopyProjectionExportPath(locale?: Locale) {
  const { toast } = useToast();
  const { copy } = useCopyToClipboard({
    onSuccess: (value) => toast(t('common.copied', { value }, locale), 'success'),
    onError: () => toast(t('projections.toast_copy_failed', undefined, locale), 'error'),
  });
  return (exportPath: string) => void copy(exportPath);
}

export interface UseProjectionMountParams {
  csrfToken: string;
  sourceKind: 's3_bucket' | 'oci_repository_tag';
  defaultTarget?: ProjectionMountTarget | null;
  mountOpen: boolean;
  onMountOpenChange: (open: boolean) => void;
}

export function useProjectionMount({
  csrfToken,
  sourceKind,
  defaultTarget,
  mountOpen,
  onMountOpenChange,
}: UseProjectionMountParams) {
  const { toast } = useToast();
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  // Serialize server mutations across the mounted section's scope transitions.
  const [busy, setBusy] = React.useState(false);

  const [projectionId, setProjectionId] = React.useState('');
  const [exportPath, setExportPath] = React.useState('');
  const [targetName, setTargetName] = React.useState('');
  const [prefixOrRef, setPrefixOrRef] = React.useState('');
  const [modeKind, setModeKind] = React.useState<'read_only' | 'cow_branch_overlay'>('read_only');
  const [branchId, setBranchId] = React.useState('');
  const defaultBucketOrRepo = defaultTarget?.bucketOrRepo ?? '';
  const defaultPrefixOrRef =
    defaultTarget?.prefixOrRef ?? (sourceKind === 'oci_repository_tag' ? 'latest' : '');
  const projections = useResource(
    async () => {
      const list = await listUserProjections(sourceKind);
      if (!defaultBucketOrRepo) return list;
      return list.filter((p) => projectionTarget(p.source) === defaultBucketOrRepo);
    },
    [],
    { key: projectionKey(sourceKind, defaultBucketOrRepo) },
  );
  // Endpoint hints are advisory: settle independently of the projection list.
  const endpointHints = useResource(getUserEndpoints, [sourceKind]);

  React.useEffect(() => {
    if (!mountOpen) return;
    const baseName = defaultBucketOrRepo;
    const sub = defaultPrefixOrRef;
    const idPrefix = sourceKind === 's3_bucket' ? 's3' : 'oci';
    const cleanTarget = sanitizeId(baseName || 'mount');
    setTargetName(baseName);
    setPrefixOrRef(sub);
    setProjectionId(`proj-${idPrefix}-${cleanTarget}`);
    setExportPath(baseName ? `/${idPrefix}/${baseName.replace(/^\/+/, '')}` : `/${idPrefix}/view`);
    setModeKind('read_only');
    setBranchId(`exp/${cleanTarget}`);
  }, [mountOpen, defaultBucketOrRepo, defaultPrefixOrRef, sourceKind]);

  async function handleMount(event: React.FormEvent) {
    event.preventDefault();
    if (!projectionId.trim() || !exportPath.trim() || !targetName.trim() || busy) return;
    setBusy(true);
    try {
      const source: ProjectionSource =
        sourceKind === 's3_bucket'
          ? {
              kind: 's3_bucket',
              bucket: targetName.trim(),
              prefix: prefixOrRef.trim().replace(/^\/+/, ''),
            }
          : {
              kind: 'oci_repository_tag',
              repository: targetName.trim(),
              reference: prefixOrRef.trim() || 'latest',
            };
      const mode: ProjectionMode =
        modeKind === 'cow_branch_overlay'
          ? {
              kind: 'cow_branch_overlay',
              branch_id: branchId.trim() || `proj/${projectionId.trim()}`,
            }
          : { kind: 'read_only' };
      await createUserProjection(
        {
          projection_id: projectionId.trim(),
          export_path: exportPath.trim(),
          source,
          mode,
        },
        csrfToken,
      );
      toast(
        t('projections.toast_mounted', { id: projectionId.trim(), path: exportPath.trim() }),
        'success',
      );
      if (projections.scope.isCurrent()) onMountOpenChange(false);
      await projections.scope.invalidate(affectsProjectionKey(source));
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        toastFailure(toast, t('projections.toast_source_denied'), err);
      } else if (err instanceof ApiError && err.status === 409) {
        toastFailure(toast, t('projections.toast_exists'), err);
      } else {
        toastFailure(toast, t('projections.toast_mount_failed'), err);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleUnmount(id: string) {
    const projection = projections.data?.find((p) => p.projection_id === id);
    if (busy || !projection) return;
    setBusy(true);
    try {
      await deleteUserProjection(id, csrfToken);
      toast(t('projections.toast_unmounted', { id }), 'success');
      await projections.scope.invalidate(affectsProjectionKey(projection.source));
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError && err.status === 403
          ? t('projections.toast_unmount_denied')
          : t('projections.toast_unmount_projection_failed'),
        err,
      );
    } finally {
      setBusy(false);
    }
  }

  return {
    projections,
    endpointHints,
    page,
    setPage,
    pageSize,
    setPageSize,
    busy,
    projectionId,
    setProjectionId,
    exportPath,
    setExportPath,
    targetName,
    setTargetName,
    prefixOrRef,
    setPrefixOrRef,
    modeKind,
    setModeKind,
    branchId,
    setBranchId,
    handleMount,
    handleUnmount,
  };
}
