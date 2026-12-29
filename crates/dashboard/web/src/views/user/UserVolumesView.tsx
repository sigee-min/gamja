import * as React from 'react';
import { useNotifiedAction } from '@/hooks/useAsyncAction';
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
  const { loading: busy, run, done } = useNotifiedAction();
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
    if (!selectedVolumeId || !name) return false;
    const operation = {
      action: t('volumes.create_snapshot', undefined, locale),
      target: `${selectedVolumeId} / ${name}`,
    };
    return (
      await run(operation, async () => {
        await createUserVolumeSnapshot(selectedVolumeId, name, csrfToken);
        done(operation);
        await snapshotsResource.scope.invalidate();
      })
    ).ok;
  }

  async function handleRestoreSnapshot(target: VolumeSnapshot): Promise<boolean> {
    if (!selectedVolumeId) return false;
    const operation = {
      action: t('volumes.restore_title', undefined, locale),
      target: `${selectedVolumeId} / ${target.snap_id}`,
    };
    return (
      await run(operation, async () => {
        await restoreUserVolumeSnapshot(selectedVolumeId, target.snap_id, csrfToken);
        done(operation);
        await snapshotsResource.scope.invalidate();
        await volumesResource.reload();
      })
    ).ok;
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
