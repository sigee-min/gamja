import * as React from 'react';
import { FileActionDialogs } from '@/components/user/files/FileActionDialogs';
import { ShareDirectoryPanel } from '@/components/user/files/ShareDirectoryPanel';
import { ShareListPanel } from '@/components/user/files/ShareListPanel';
import { ShareMountCards, type WebdavAccess } from '@/components/user/files/ShareMountCards';
import { useCursorPage } from '@/hooks/useCursorPage';
import { useRequestScope, useResource, type RequestScope } from '@/hooks/useResource';
import { useStorageUpload } from '@/hooks/useStorageUpload';
import {
  ApiError,
  containerCommand,
  getShares,
  getUserUsage,
  listFiles,
  settle,
} from '@/lib/api';
import type {
  ContainerRecord,
  FileEntry,
  FileListResponse,
  Locale,
  ShareInfo,
  UserUsageResponse,
} from '@/lib/types';

export interface FilesViewProps {
  csrfToken: string;
  locale: Locale;
  selectedShareId: string | null;
  onSelectShareId: (shareId: string | null) => void;
  onSharesLoaded?: (shares: ShareInfo[]) => void;
}

interface SharesSnapshot {
  shares: ShareInfo[];
  containers: ContainerRecord[];
  canCreateShare: boolean;
  webdav: WebdavAccess & { csrfToken: string };
  usage: UserUsageResponse | null;
  usageError: Error | null;
  keepContainers?: boolean;
}

export function FilesView({
  csrfToken,
  locale,
  selectedShareId,
  onSelectShareId,
  onSharesLoaded,
}: FilesViewProps) {
  const sharesResource = useResource<SharesSnapshot>(
    async ({ signal }) => {
      const [res, usageRes] = await Promise.all([getShares(), settle(getUserUsage())]);
      const shares = res.shares ?? [];
      if (!signal.aborted) onSharesLoaded?.(shares);

      let containers: ContainerRecord[] = [];
      let canCreateShare = false;
      let keepContainers = false;
      try {
        const contRes = (await containerCommand(
          { operation: 'list', kind: 'share', name: '' },
          csrfToken,
        )) as { containers?: ContainerRecord[]; can_create?: boolean };
        containers = contRes.containers ?? [];
        canCreateShare = contRes.can_create === true;
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 404)) keepContainers = true;
      }

      return {
        shares,
        containers,
        canCreateShare,
        webdav: {
          csrfToken,
          endpoint: res.webdav_endpoint ?? null,
          shareIds: res.webdav_shares ?? [],
        },
        usage: usageRes.ok ? usageRes.value : null,
        usageError: usageRes.ok ? null : usageRes.error,
        keepContainers,
      };
    },
    [csrfToken],
    {
      reconcile: (prev, next) => ({
        ...next,
        usage: next.usageError ? (prev?.usage ?? null) : next.usage,
        containers: next.keepContainers ? (prev?.containers ?? []) : next.containers,
        canCreateShare: next.keepContainers ? (prev?.canCreateShare ?? false) : next.canCreateShare,
      }),
    },
  );

  const shares = sharesResource.data?.shares ?? [];
  const containers = sharesResource.data?.containers ?? [];
  const canCreateShare = sharesResource.data?.canCreateShare ?? false;
  const webdav = sharesResource.error ? null : (sharesResource.data?.webdav ?? null);
  const usage = sharesResource.data?.usage ?? null;
  const usageError = sharesResource.data?.usageError ?? null;
  const loadingShares = sharesResource.refreshing;
  const sharesError = sharesResource.error;
  const sharesUpdatedAt = sharesResource.updatedAt;
  const loadShares = sharesResource.reload;

  if (!selectedShareId) {
    return (
      <div className="space-y-4">
        <ShareListPanel
          shares={shares}
          containers={containers}
          canCreateShare={canCreateShare}
          usage={usage}
          loadingShares={loadingShares}
          sharesError={sharesError}
          sharesUpdatedAt={sharesUpdatedAt}
          usageError={usageError}
          csrfToken={csrfToken}
          locale={locale}
          onSelectShareId={onSelectShareId}
          onRefresh={loadShares}
        />
      </div>
    );
  }

  const share = shares.find((s) => s.id === selectedShareId) ?? {
    id: selectedShareId,
    name: selectedShareId,
    host: '',
    port: 2049,
    read_only: false,
  };

  return (
    <ShareDirectoryView
      key={selectedShareId}
      share={share}
      csrfToken={csrfToken}
      locale={locale}
      // An answer for an earlier session says nothing about this one.
      webdav={webdav?.csrfToken === csrfToken ? webdav : null}
      sharesError={sharesError}
      loadingShares={loadingShares}
      onReloadShares={loadShares}
      onBackToShares={() => onSelectShareId(null)}
    />
  );
}

interface ShareDirectoryViewProps {
  share: ShareInfo;
  csrfToken: string;
  locale: Locale;
  webdav: WebdavAccess | null;
  sharesError: Error | null;
  loadingShares: boolean;
  onReloadShares: () => Promise<void>;
  onBackToShares: () => void;
}

function ShareDirectoryView({
  share,
  csrfToken,
  locale,
  webdav,
  sharesError,
  loadingShares,
  onReloadShares,
  onBackToShares,
}: ShareDirectoryViewProps) {
  const [dirPath, setDirPath] = React.useState('');
  const scope = useRequestScope(JSON.stringify([share.id, dirPath]));

  return (
    <div className="space-y-4">
      {/* Rows, dialogs, pagination and native file picker belong to this visit only. */}
      <DirectoryContents
        key={scope.key}
        scope={scope}
        share={share}
        dirPath={dirPath}
        csrfToken={csrfToken}
        locale={locale}
        onBackToShares={onBackToShares}
        onNavigatePath={setDirPath}
      />
      <ShareMountCards
        share={share}
        webdav={webdav}
        error={sharesError}
        retrying={loadingShares}
        onRetry={onReloadShares}
        csrfToken={csrfToken}
      />
    </div>
  );
}

interface DirectoryContentsProps {
  scope: RequestScope;
  share: ShareInfo;
  dirPath: string;
  csrfToken: string;
  locale: Locale;
  onBackToShares: () => void;
  onNavigatePath: (path: string) => void;
}

function DirectoryContents({
  scope,
  share,
  dirPath,
  csrfToken,
  locale,
  onBackToShares,
  onNavigatePath,
}: DirectoryContentsProps) {
  const selectedShareId = share.id;
  const [pathInput, setPathInput] = React.useState(dirPath);

  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [renameTarget, setRenameTarget] = React.useState<FileEntry | null>(null);
  const [deleteEntryTarget, setDeleteEntryTarget] = React.useState<FileEntry | null>(null);

  const dirResource = useCursorPage<FileListResponse>(
    scope.key,
    (after, signal) =>
      listFiles(
        { share: selectedShareId, path: dirPath, after },
        { csrf: csrfToken, signal },
      ),
    [csrfToken],
  );

  const fileList = dirResource.data ?? null;
  const loadingEntries = dirResource.refreshing;
  const entriesError = dirResource.error;
  const entriesUpdatedAt = dirResource.updatedAt;
  const loadDirectory = dirResource.reload;

  const uploads = useStorageUpload({
    canDispatch: scope.isCurrent,
    onReload: dirResource.restart,
    locale,
  });

  function handleUploadFile(file: File) {
    return uploads.performUpload(file, {
      target: {
        csrf: csrfToken,
        kind: 'files',
        share: selectedShareId,
        path: dirPath ? `${dirPath}/${file.name}` : file.name,
      },
      maxBytes: fileList?.max_upload_bytes,
      resumable: fileList?.resumable,
    });
  }

  function navigatePath(nextPath: string) {
    if (!scope.isCurrent()) return;
    const clean = nextPath.replace(/^\/+|\/+$/g, '');
    setPathInput(clean);
    if (clean === dirPath) void loadDirectory();
    else onNavigatePath(clean);
  }

  return (
    <>
      <ShareDirectoryPanel
        share={share}
        selectedShareId={selectedShareId}
        dirPath={dirPath}
        pathInput={pathInput}
        onPathInputChange={setPathInput}
        onNavigatePath={navigatePath}
        fileList={fileList}
        loadingEntries={loadingEntries}
        entriesError={entriesError}
        entriesUpdatedAt={entriesUpdatedAt}
        entryNavigation={dirResource.navigation}
        uploadProgress={uploads.uploadProgress}
        uploadStatusText={uploads.uploadStatusText}
        onUploadFile={handleUploadFile}
        onCancelUpload={uploads.cancelUpload}
        locale={locale}
        onBackToShares={onBackToShares}
        onOpenMkdir={() => setMkdirOpen(true)}
        onRefresh={loadDirectory}
        onRenameEntry={setRenameTarget}
        onDeleteEntry={setDeleteEntryTarget}
      />

      <FileActionDialogs
        selectedShareId={selectedShareId}
        dirPath={dirPath}
        csrfToken={csrfToken}
        locale={locale}
        mkdirOpen={mkdirOpen}
        onMkdirOpenChange={setMkdirOpen}
        renameTarget={renameTarget}
        onRenameTargetChange={setRenameTarget}
        deleteEntryTarget={deleteEntryTarget}
        onDeleteEntryTargetChange={setDeleteEntryTarget}
        onReloadDirectory={dirResource.restart}
      />
    </>
  );
}
