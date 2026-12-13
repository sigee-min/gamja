import * as React from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { useResource } from '@/hooks/useResource';
import { loadUserVolumesInventory } from '@/hooks/useUserInventory';
import {
  ApiError,
  createUserVolumeSnapshot,
  getUserVolumeSnapshots,
  restoreUserVolumeSnapshot,
} from '@/lib/api';
import type { Locale, UserVolume, VolumeSnapshot } from '@/lib/types';
import { VolumeDetailView } from './volumes/VolumeDetailView';
import { VolumeListView } from './volumes/VolumeListView';
import { t } from '@/lib/i18n';

export interface UserVolumesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedVolumeId: string | null;
  onSelectVolumeId: (id: string | null) => void;
  onVolumesLoaded?: (volumes: UserVolume[]) => void;
}

export function UserVolumesView({
  csrfToken,
  locale,
  selectedVolumeId,
  onSelectVolumeId,
  onVolumesLoaded,
}: UserVolumesViewProps) {
  const { toast } = useToast();
  const [busy, setBusy] = React.useState(false);
  const onVolumesLoadedRef = React.useRef(onVolumesLoaded);
  onVolumesLoadedRef.current = onVolumesLoaded;

  const volumesResource = useResource(loadUserVolumesInventory, []);

  const snapshotsResource = useResource<VolumeSnapshot[] | null>(
    async () => {
      if (!selectedVolumeId) return null;
      try {
        const res = await getUserVolumeSnapshots(selectedVolumeId);
        return res.snapshots ?? [];
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) {
          return [];
        }
        throw err;
      }
    },
    [],
    { key: selectedVolumeId ?? '' },
  );

  React.useEffect(() => {
    if (volumesResource.data !== undefined) {
      onVolumesLoadedRef.current?.(volumesResource.data);
    }
  }, [volumesResource.data]);

  async function handleCreateSnapshot(name: string): Promise<boolean> {
    if (!selectedVolumeId || !name || busy) return false;
    setBusy(true);
    try {
      await createUserVolumeSnapshot(selectedVolumeId, name, csrfToken);
      toast(t('volumes.snapshot_created', { name }, locale), 'success');
      await snapshotsResource.scope.invalidate();
      return true;
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('volumes.snapshot_failed_status', { status: err.status }, locale)
          : t('volumes.snapshot_failed', undefined, locale),
        err,
      );
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleRestoreSnapshot(target: VolumeSnapshot): Promise<boolean> {
    if (!selectedVolumeId || busy) return false;
    setBusy(true);
    try {
      await restoreUserVolumeSnapshot(selectedVolumeId, target.snap_id, csrfToken);
      toast(t('volumes.restored', { id: target.snap_id }, locale), 'success');
      await snapshotsResource.scope.invalidate();
      await volumesResource.reload();
      return true;
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('volumes.restore_failed_status', { status: err.status }, locale)
          : t('volumes.restore_failed', undefined, locale),
        err,
      );
      return false;
    } finally {
      setBusy(false);
    }
  }

  if (selectedVolumeId) {
    return (
      <VolumeDetailView
        volumeId={selectedVolumeId}
        volumesResource={volumesResource}
        locale={locale}
        snapshots={snapshotsResource}
        busy={busy}
        onBack={() => onSelectVolumeId(null)}
        onCreateSnapshot={handleCreateSnapshot}
        onRestoreSnapshot={handleRestoreSnapshot}
      />
    );
  }

  return (
    <VolumeListView
      volumes={volumesResource}
      locale={locale}
      onSelectVolumeId={onSelectVolumeId}
    />
  );
}
