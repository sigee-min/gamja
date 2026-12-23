import type { Locale } from '@/lib/types';
import { ManifestDetailView } from './registry/ManifestDetailView';
import { RepositoryImagesView } from './registry/RepositoryImagesView';
import { RepositoryListView } from './registry/RepositoryListView';
import { useRegistryState } from './registry/useRegistryState';

export interface RegistryViewProps {
  csrfToken: string;
  locale: Locale;
  selectedRepo: string | null;
  onSelectRepo: (repo: string | null) => void;
  onReposLoaded?: (repos: string[]) => void;
}

export function RegistryView({
  csrfToken,
  locale,
  selectedRepo,
  onSelectRepo,
  onReposLoaded,
}: RegistryViewProps) {
  const state = useRegistryState({ csrfToken, selectedRepo, onReposLoaded });

  if (!selectedRepo) {
    return (
      <RepositoryListView
        csrfToken={csrfToken}
        locale={locale}
        repoData={state.repoData}
        usage={state.usage}
        prefixInput={state.prefixInput}
        loadingRepos={state.loadingRepos}
        reposError={state.reposError}
        reposUpdatedAt={state.reposUpdatedAt}
        reposNavigation={state.reposNavigation}
        onRefreshRepos={state.refreshRepos}
        usageError={state.usageError}
        createRepoOpen={state.createRepoOpen}
        newRepoName={state.newRepoName}
        busy={state.busy}
        mountOpen={state.mountOpen}
        mountTargetRepo={state.mountTargetRepo}
        mountTargetRef={state.mountTargetRef}
        onPrefixInputChange={state.setPrefixInput}
        onSelectRepo={onSelectRepo}
        onLoadRepos={state.loadRepos}
        onCreateRepoOpenChange={state.setCreateRepoOpen}
        onNewRepoNameChange={state.setNewRepoName}
        onCreateRepo={(e) => void state.handleCreateRepo(e)}
        onMountOpenChange={state.setMountOpen}
        onOpenMount={(repo) => state.openMountFor(repo, 'latest')}
      />
    );
  }

  if (state.selectedRef) {
    return (
      <ManifestDetailView
        locale={locale}
        selectedRepo={selectedRepo}
        selectedRef={state.selectedRef}
        manifestResource={state.manifestResource}
        deleteTarget={state.deleteTarget}
        onSelectRepo={onSelectRepo}
        onBackToRepo={() => state.setSelectedRef(null)}
        onSetDeleteTarget={state.setDeleteTarget}
        onDeleteImage={() => void state.handleDeleteImage()}
      />
    );
  }

  return (
    <RepositoryImagesView
      csrfToken={csrfToken}
      locale={locale}
      selectedRepo={selectedRepo}
      mode={state.mode}
      imagesResource={state.imagesResource}
      deleteTarget={state.deleteTarget}
      mountOpen={state.mountOpen}
      mountTargetRepo={state.mountTargetRepo}
      mountTargetRef={state.mountTargetRef}
      onSelectRepo={onSelectRepo}
      onModeChange={state.setMode}
      onSelectRef={state.setSelectedRef}
      onOpenMount={(repo, sampleTag) => state.openMountFor(repo, sampleTag)}
      onMountOpenChange={state.setMountOpen}
      onSetDeleteTarget={state.setDeleteTarget}
      onDeleteImage={() => void state.handleDeleteImage()}
    />
  );
}
