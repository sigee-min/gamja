import * as React from 'react';
import { useNotifications } from '@/components/shared/notifications';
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
  const { done, failed } = useNotifications();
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
    const operation = {
      action: t('volumes.create_snapshot', undefined, locale),
      target: `${selectedVolumeId} / ${name}`,
    };
    setBusy(true);
    try {
      await createUserVolumeSnapshot(selectedVolumeId, name, csrfToken);
      done(operation);
      await snapshotsResource.scope.invalidate();
      return true;
    } catch (err) {
      failed(operation, err);
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleRestoreSnapshot(target: VolumeSnapshot): Promise<boolean> {
    if (!selectedVolumeId || busy) return false;
    const operation = {
      action: t('volumes.restore_title', undefined, locale),
      target: `${selectedVolumeId} / ${target.snap_id}`,
    };
    setBusy(true);
    try {
      await restoreUserVolumeSnapshot(selectedVolumeId, target.snap_id, csrfToken);
      done(operation);
      await snapshotsResource.scope.invalidate();
      await volumesResource.reload();
      return true;
    } catch (err) {
      failed(operation, err);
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
