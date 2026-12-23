import * as React from 'react';
import { FileActionDialogs } from '@/components/user/files/FileActionDialogs';
import { ShareDirectoryPanel } from '@/components/user/files/ShareDirectoryPanel';
import { ShareListPanel } from '@/components/user/files/ShareListPanel';
import { ShareMountCards, type WebdavAccess } from '@/components/user/files/ShareMountCards';
import { useLatestRequest, useRequestScope, type RequestScope } from '@/hooks/useLatestRequest';
import { useCursorPage } from '@/hooks/useCursorPage';
import { useStorageUpload } from '@/hooks/useStorageUpload';
import {
  ApiError,
  containerCommand,
  getShares,
  getUserUsage,
  listFiles,
  settle,
  toError,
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

export function FilesView({
  csrfToken,
  locale,
  selectedShareId,
  onSelectShareId,
  onSharesLoaded,
}: FilesViewProps) {
  const [shares, setShares] = React.useState<ShareInfo[]>([]);
  const [containers, setContainers] = React.useState<ContainerRecord[]>([]);
  const [canCreateShare, setCanCreateShare] = React.useState(false);
  const [webdav, setWebdav] = React.useState<(WebdavAccess & { csrfToken: string }) | null>(null);
  const [usage, setUsage] = React.useState<UserUsageResponse | null>(null);
  const [loadingShares, setLoadingShares] = React.useState(true);
  const [sharesError, setSharesError] = React.useState<Error | null>(null);
  const [sharesUpdatedAt, setSharesUpdatedAt] = React.useState<number | null>(null);
  const [usageError, setUsageError] = React.useState<Error | null>(null);

  const sharesReq = useLatestRequest();

  const loadShares = React.useCallback(async () => {
    const token = sharesReq.begin();
    setLoadingShares(true);
    try {
      const [res, usageRes] = await Promise.all([getShares(), settle(getUserUsage())]);
      if (!sharesReq.isCurrent(token)) return;
      setShares(res.shares ?? []);
      setSharesError(null);
      setSharesUpdatedAt(Date.now());
      setWebdav({
        csrfToken,
        endpoint: res.webdav_endpoint ?? null,
        shareIds: res.webdav_shares ?? [],
      });
      if (usageRes.ok) setUsage(usageRes.value);
      setUsageError(usageRes.ok ? null : usageRes.error);
      onSharesLoaded?.(res.shares ?? []);

      try {
        const contRes = (await containerCommand(
          { operation: 'list', kind: 'share', name: '' },
          csrfToken,
        )) as { containers?: ContainerRecord[]; can_create?: boolean };
        if (!sharesReq.isCurrent(token)) return;
        setContainers(contRes.containers ?? []);
        setCanCreateShare(contRes.can_create === true);
      } catch (err) {
        if (!sharesReq.isCurrent(token)) return;
        if (err instanceof ApiError && err.status === 404) {
          setContainers([]);
          setCanCreateShare(false);
        }
      }
    } catch (err) {
      if (!sharesReq.isCurrent(token)) return;
      setSharesError(toError(err));
      setWebdav(null);
    } finally {
      if (sharesReq.isCurrent(token)) {
        setLoadingShares(false);
      }
    }
  }, [sharesReq, csrfToken, onSharesLoaded]);

  React.useEffect(() => {
    void loadShares();
  }, [loadShares]);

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
