import * as React from 'react';
import { useNotifications } from '@/components/shared/notifications';
import { useCursorPage } from '@/hooks/useCursorPage';
import { useResource } from '@/hooks/useResource';
import { createUserRepository, getRegistry, getUserUsage, registryCommand } from '@/lib/api';
import type { RegistryImage, RegistryQueryResponse, UserUsageResponse } from '@/lib/types';
import { t } from '@/lib/i18n';

export function useRegistryState({
  csrfToken,
  selectedRepo,
  onReposLoaded,
}: {
  csrfToken: string;
  selectedRepo: string | null;
  onReposLoaded?: (repos: string[]) => void;
}) {
  const { done, failed } = useNotifications();

  const [prefixInput, setPrefixInput] = React.useState('');
  const [submittedPrefix, setSubmittedPrefix] = React.useState('');

  const [createRepoOpen, setCreateRepoOpen] = React.useState(false);
  const [newRepoName, setNewRepoName] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  const [mode, setMode] = React.useState<'tags' | 'manifests'>('tags');
  const [selectedManifestScope, setSelectedManifestScope] = React.useState<{
    repo: string;
    mode: 'tags' | 'manifests';
    ref: string;
  } | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<RegistryImage | null>(null);

  const [mountOpen, setMountOpen] = React.useState(false);
  const [mountTargetRepo, setMountTargetRepo] = React.useState<string | null>(null);
  const [mountTargetRef, setMountTargetRef] = React.useState<string>('latest');

  const activeSelection =
    selectedManifestScope &&
    selectedManifestScope.repo === selectedRepo &&
    selectedManifestScope.mode === mode
      ? selectedManifestScope
      : null;
  // Retire the previous selection before rendering a new repository or mode.
  // Merely masking it would revive the old manifest on A -> B -> A.
  if (selectedManifestScope !== activeSelection) setSelectedManifestScope(activeSelection);
  const selectedRef = activeSelection?.ref ?? null;

  const setSelectedRef = React.useCallback(
    (ref: string | null) => {
      if (!ref || !selectedRepo) {
        setSelectedManifestScope(null);
      } else {
        setSelectedManifestScope({ repo: selectedRepo, mode, ref });
      }
    },
    [selectedRepo, mode],
  );

  const reposResource = useCursorPage<RegistryQueryResponse>(
    JSON.stringify([submittedPrefix]),
    (after, signal) =>
      getRegistry(
        { prefix: submittedPrefix, ...(after === null ? {} : { after }) },
        { csrf: csrfToken, signal },
      ),
    [csrfToken],
  );
  const usageResource = useResource<UserUsageResponse>(() => getUserUsage(), [csrfToken]);
  const repoData = reposResource.data ?? null;

  React.useEffect(() => {
    if (repoData && submittedPrefix === '' && reposResource.navigation.page === 1) {
      onReposLoaded?.((repoData.items ?? []).filter((x): x is string => typeof x === 'string'));
    }
  }, [repoData, submittedPrefix, reposResource.navigation.page, onReposLoaded]);

  async function refreshRepos() {
    await Promise.all([reposResource.reload(), usageResource.reload()]);
  }

  async function loadRepos(prefix: string) {
    if (prefix === submittedPrefix) {
      await Promise.all([reposResource.restart(), usageResource.reload()]);
    } else {
      setSubmittedPrefix(prefix);
      await usageResource.reload();
    }
  }

  const repositoryScopePrefix = selectedRepo ? `${selectedRepo}\0` : '';
  const imagesKey = selectedRepo ? `${repositoryScopePrefix}${mode}` : '';
  const imagesResource = useCursorPage<RegistryQueryResponse>(
    imagesKey,
    async (after, signal) => {
      if (!selectedRepo) return null;
      return getRegistry(
        {
          repository: selectedRepo,
          manifests: mode === 'manifests',
          ...(after === null ? {} : { after }),
        },
        { csrf: csrfToken, signal },
      );
    },
    [csrfToken],
  );

  const manifestKey = selectedRepo && selectedRef ? `${repositoryScopePrefix}${selectedRef}` : '';
  const manifestResource = useResource<RegistryQueryResponse | null>(
    async () => {
      if (!selectedRepo || !selectedRef) return null;
      return getRegistry(
        { repository: selectedRepo, reference: selectedRef },
        { csrf: csrfToken },
      );
    },
    [csrfToken],
    { key: manifestKey },
  );

  async function handleCreateRepo(event: React.FormEvent) {
    event.preventDefault();
    const trimmed = newRepoName.trim();
    if (!trimmed || busy) return;
    const operation = { action: t('userView.new_repository'), target: trimmed };
    setBusy(true);
    try {
      await createUserRepository(trimmed, csrfToken);
      setCreateRepoOpen(false);
      setNewRepoName('');
      done(operation);
      await Promise.all([reposResource.scope.invalidate(() => true), usageResource.reload()]);
    } catch (err) {
      failed(operation, err);
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteImage() {
    if (!selectedRepo || !deleteTarget || busy) return;
    const operation = {
      action: t('registry.delete_ref_title'),
      target: `${selectedRepo}:${deleteTarget.reference}`,
    };
    setBusy(true);
    try {
      await registryCommand(
        {
          operation: 'delete',
          repository: selectedRepo,
          reference: deleteTarget.reference,
          revision: deleteTarget.revision,
        },
        csrfToken,
      );
      done(operation);
      setDeleteTarget((current) => (current === deleteTarget ? null : current));
      // Retire the deleted reference even if it was reopened while the command was pending.
      setSelectedManifestScope((current) =>
        current?.repo === selectedRepo && current.ref === deleteTarget.reference ? null : current,
      );
      // A deletion affects this repository in either list mode, even after navigation.
      await imagesResource.scope.invalidate((key) => key?.startsWith(repositoryScopePrefix) ?? false);
    } catch (err) {
      failed(operation, err);
    } finally {
      setBusy(false);
    }
  }

  function openMountFor(repo: string, reference = 'latest') {
    setMountTargetRepo(repo);
    setMountTargetRef(reference);
    setMountOpen(true);
  }

  return {
    repoData,
    usage: usageResource.data ?? null,
    usageError: usageResource.error,
    reposError: reposResource.error,
    reposUpdatedAt: reposResource.updatedAt,
    reposNavigation: reposResource.navigation,
    refreshRepos,
    prefixInput,
    setPrefixInput,
    loadingRepos: reposResource.refreshing,
    createRepoOpen,
    setCreateRepoOpen,
    newRepoName,
    setNewRepoName,
    busy,
    mode,
    setMode,
    imagesResource,
    selectedRef,
    setSelectedRef,
    manifestResource,
    deleteTarget,
    setDeleteTarget,
    mountOpen,
    setMountOpen,
    mountTargetRepo,
    mountTargetRef,
    loadRepos,
    handleCreateRepo,
    handleDeleteImage,
    openMountFor,
  };
}
