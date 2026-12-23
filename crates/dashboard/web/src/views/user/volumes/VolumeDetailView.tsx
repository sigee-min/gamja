import * as React from 'react';
import { ArrowLeft, Plus, RefreshCw, RotateCcw } from 'lucide-react';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { EmptyState, ResourceView, StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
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
import type { Locale, UserVolume, VolumeSnapshot } from '@/lib/types';
import { MountState } from './MountState';
import { VolumeK8sYamlCards } from './VolumeK8sYamlCards';
import { VolumeSnapshotDialogs } from './VolumeSnapshotDialogs';

export interface VolumeDetailViewProps {
  volumeId: string;
  volumesResource: Resource<UserVolume[]>;
  locale: Locale;
  snapshots: Resource<VolumeSnapshot[] | null>;
  busy: boolean;
  onBack: () => void;
  onCreateSnapshot: (name: string) => Promise<boolean>;
  onRestoreSnapshot: (snap: VolumeSnapshot) => Promise<boolean>;
}

export function VolumeDetailView({
  volumeId,
  volumesResource,
  locale,
  snapshots,
  busy,
  onBack,
  onCreateSnapshot,
  onRestoreSnapshot,
}: VolumeDetailViewProps) {
  const [snapPage, setSnapPage] = React.useState(1);
  const [snapPageSize, setSnapPageSize] = React.useState(10);
  const [createSnapOpen, setCreateSnapOpen] = React.useState(false);
  const [snapName, setSnapName] = React.useState('');
  const [restoreTarget, setRestoreTarget] = React.useState<VolumeSnapshot | null>(null);

  const volume = React.useMemo(
    () => volumesResource.data?.find((v) => v.id === volumeId),
    [volumesResource.data, volumeId],
  );
  const hasSnapshots = Array.isArray(snapshots.data);
  const snapshotList: VolumeSnapshot[] = Array.isArray(snapshots.data) ? snapshots.data : [];

  React.useEffect(() => {
    setSnapPage(1);
  }, [volumeId, snapshots.data]);

  const pagedSnaps = paginateSlice(snapshotList, snapPage, snapPageSize);
  const pvcName = volume?.pvc_name || volumeId;
  const snapshotsSubject = t('user.snapshots', undefined, locale);

  async function handleCreateSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = snapName.trim();
    if (!trimmed || busy) return;
    const ok = await onCreateSnapshot(trimmed);
    if (ok) {
      setCreateSnapOpen(false);
      setSnapName('');
    }
  }

  async function handleConfirmRestore() {
    if (!restoreTarget || busy) return;
    const ok = await onRestoreSnapshot(restoreTarget);
    if (ok) {
      setRestoreTarget(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2 text-sm">
          <Button variant="ghost" size="sm" className="-ml-3" onClick={onBack} icon={ArrowLeft}>
            {t('user.volumes', undefined, locale)}
          </Button>
          <span className="text-ink3">/</span>
          <h2 className="font-code font-semibold wrap-anywhere">{pvcName}</h2>
          {volume && <MountState state={volume.mount_state} />}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            onClick={() => void snapshots.reload()}
            disabled={snapshots.refreshing}
            icon={RefreshCw}
          >
            {t('nav.refresh', undefined, locale)}
          </Button>
          <Button
            variant="primary"
            onClick={() => {
              setSnapName(`snap-${Date.now()}`);
              setCreateSnapOpen(true);
            }}
            icon={Plus}
          >
            {t('volumes.create_snapshot', undefined, locale)}
          </Button>
        </div>
      </div>

      <ResourceView
        resource={volumesResource}
        subject={t('user.volumes', undefined, locale)}
      >
        {() =>
          volume ? (
            <Facts
              items={[
                [t('volumes.capacity', undefined, locale), byteText(volume.capacity_bytes)],
                [t('volumes.attached_node', undefined, locale), volume.attached_node || '-'],
                [t('userView.namespace', undefined, locale), volume.namespace || '-'],
                [t('volumes.tier', undefined, locale), volume.tier || '-'],
              ]}
            />
          ) : (
            <EmptyState
              title={t('userView.volume_missing', undefined, locale)}
              action={
                <Button
                  onClick={() => void volumesResource.reload()}
                  disabled={volumesResource.refreshing}
                  icon={RefreshCw}
                >
                  {t('nav.refresh', undefined, locale)}
                </Button>
              }
            />
          )
        }
      </ResourceView>

      {hasSnapshots && snapshots.error && (
        <StaleNotice
          error={snapshots.error}
          subject={snapshotsSubject}
          updatedAt={snapshots.updatedAt}
          onRetry={() => void snapshots.reload()}
          retrying={snapshots.refreshing}
        />
      )}

      <Card className="overflow-hidden">
        <CardHeader>
          <CardTitle>{snapshotsSubject}</CardTitle>
        </CardHeader>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('user.col_name', undefined, locale)}</TableHead>
              <TableHead>{t('user.col_size', undefined, locale)}</TableHead>
              <TableHead>{t('user.col_created', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('common.action', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pagedSnaps.rows.length === 0 ? (
              <TableStateRow
                colSpan={4}
                subject={snapshotsSubject}
                loading={hasSnapshots ? false : snapshots.refreshing}
                error={hasSnapshots ? null : snapshots.error}
                emptyMessage={t('empty.snapshots', undefined, locale)}
                onRetry={() => void snapshots.reload()}
              />
            ) : (
              pagedSnaps.rows.map((snap) => (
                <TableRow key={snap.snap_id}>
                  <TableCell>
                    {snap.name && <span className="block font-medium wrap-anywhere">{snap.name}</span>}
                    <span className={snap.name ? 'text-xs text-ink3' : undefined}>
                      <Name>{snap.snap_id}</Name>
                    </span>
                  </TableCell>
                  <TableCell className="tabular-nums">{byteText(snap.size_bytes)}</TableCell>
                  <TableCell className="tabular-nums">{utcTimestamp(snap.created_at_ms)}</TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      aria-label={t('userView.restore_snapshot', { name: snap.name || snap.snap_id }, locale)}
                      onClick={() => setRestoreTarget(snap)}
                      disabled={busy}
                      icon={RotateCcw}
                    >
                      {t('user.restore', undefined, locale)}
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={snapshotList.length}
          page={pagedSnaps.window.page}
          pageSize={snapPageSize}
          onPageChange={setSnapPage}
          onPageSizeChange={setSnapPageSize}
          ariaLabel={t('volumes.snapshots_pagination', undefined, locale)}
        />
      </Card>

      {volume && <VolumeK8sYamlCards volume={volume} />}

      <VolumeSnapshotDialogs
        volumeId={pvcName}
        locale={locale}
        createOpen={createSnapOpen}
        snapName={snapName}
        busy={busy}
        restoreTarget={restoreTarget}
        onCreateOpenChange={setCreateSnapOpen}
        onSnapNameChange={setSnapName}
        onCreateSubmit={(e) => void handleCreateSubmit(e)}
        onRestoreTargetChange={setRestoreTarget}
        onConfirmRestore={() => void handleConfirmRestore()}
      />
    </div>
  );
}
