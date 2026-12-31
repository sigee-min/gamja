import * as React from 'react';
import { ConsoleShell } from '@/components/layout/ConsoleShell';
import {
  pageLabel,
  pageSearchValue,
  USER_PAGES,
  type UserPage,
} from '@/components/layout/consoleNav';
import { lazyView, ViewErrorBoundary, ViewLoadingFallback } from '@/components/layout/ViewBoundary';
import { CommandDialog } from '@/components/ui/command';
import type { ReadySession } from '@/hooks/useConsoleSession';
import { SessionBoundary } from './SessionBoundary';
import { type UserSelectionState, useUserInventory } from '@/hooks/useUserInventory';
import { t } from '@/lib/i18n';
import { formatUserHashRoute, parseUserHashRoute } from '@/lib/userRouting';

const FunctionsView = lazyView(() => import('@/views/user/functions'));
const DataBrowser = lazyView(() => import('@/views/user/browser'));
const AccessDenialsView = lazyView(() => import('@/views/user/AccessDenialsView'));
const FilesView = lazyView(() =>
  import('@/views/user/FilesView').then((m) => ({ default: m.FilesView })),
);
const RegistryView = lazyView(() =>
  import('@/views/user/RegistryView').then((m) => ({ default: m.RegistryView })),
);
const UserVolumesView = lazyView(() =>
  import('@/views/user/UserVolumesView').then((m) => ({ default: m.UserVolumesView })),
);
const UserWebhooksView = lazyView(() =>
  import('@/views/user/UserWebhooksView').then((m) => ({ default: m.UserWebhooksView })),
);
const CredentialsView = lazyView(() =>
  import('@/views/user/CredentialsView').then((m) => ({ default: m.CredentialsView })),
);

function UserConsoleApp({ sessionState }: { sessionState: ReadySession }) {
  const [activePage, setActivePage] = React.useState<UserPage>(parseUserHashRoute);
  const [quickOpen, setQuickOpen] = React.useState(false);
  const [selection, setSelection] = React.useState<UserSelectionState>({
    bucket: null,
    tableName: null,
    shareId: null,
    repo: null,
    volumeId: null,
  });

  const updateSelection = React.useCallback(
    (patch: Partial<UserSelectionState>) => setSelection((prev) => ({ ...prev, ...patch })),
    [],
  );

  const { phase, session } = sessionState;
  const { inventory, inventoryState, inventorySetters } = useUserInventory({
    phase,
    session,
    onSessionExpired: sessionState.handleSessionExpired,
  });

  React.useEffect(() => {
    if (phase !== 'ready' || !session) return;
    const onHashChange = () => setActivePage(parseUserHashRoute());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [phase, session]);

  React.useEffect(() => {
    if (phase !== 'ready') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setQuickOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [phase]);

  const navigate = React.useCallback((page: UserPage) => {
    setActivePage(page);
    window.location.hash = formatUserHashRoute(page);
  }, []);

  const show = (page: UserPage, patch: Partial<UserSelectionState>) => {
    updateSelection(patch);
    navigate(page);
  };

  return (
    <>
      <ConsoleShell
        session={session}
        workspace="user"
        pages={USER_PAGES}
        activePage={activePage}
        hrefFor={(page) => formatUserHashRoute(page as UserPage)}
        locale={sessionState.locale}
        onOpenCredentials={() => navigate('credentials')}
        onWorkspaceChange={
          session.is_admin
            ? (next) => {
                if (next === 'admin') window.location.assign('/console/');
              }
            : undefined
        }
        onLocaleChange={sessionState.handleLocaleChange}
        onSignOut={() => void sessionState.handleSignOut()}
        onOpenQuickOpen={() => setQuickOpen(true)}
      >
        <ViewErrorBoundary key={`user:${activePage}`} resetKey={`user:${activePage}`}>
          <React.Suspense fallback={<ViewLoadingFallback />}>
            {(activePage === 'browser' || activePage === 'branches') && (
              <DataBrowser
                key={JSON.stringify([session.csrf_token, selection.bucket, selection.tableName])}
                csrf={session.csrf_token}
                locale={sessionState.locale}
                bucket={selection.bucket}
                table={selection.tableName}
                stacks={activePage === 'branches'}
              />
            )}
            {activePage === 'files' && (
              <FilesView
                csrfToken={session.csrf_token}
                locale={sessionState.locale}
                selectedShareId={selection.shareId}
                onSelectShareId={(shareId) => updateSelection({ shareId })}
                onSharesLoaded={inventorySetters.onSharesLoaded}
              />
            )}
            {activePage === 'registry' && (
              <RegistryView
                csrfToken={session.csrf_token}
                locale={sessionState.locale}
                selectedRepo={selection.repo}
                onSelectRepo={(repo) => updateSelection({ repo })}
                onReposLoaded={inventorySetters.onReposLoaded}
              />
            )}
            {activePage === 'volumes' && (
              <UserVolumesView
                csrfToken={session.csrf_token}
                locale={sessionState.locale}
                selectedVolumeId={selection.volumeId}
                onSelectVolumeId={(volumeId) => updateSelection({ volumeId })}
                onVolumesLoaded={inventorySetters.onVolumesLoaded}
              />
            )}
            {activePage === 'functions' && (
              <FunctionsView
                key={session.permissions_revision}
                csrf={session.csrf_token}
                buckets={inventoryState.buckets}
              />
            )}
            {activePage === 'webhooks' && (
              <UserWebhooksView csrfToken={session.csrf_token} locale={sessionState.locale} />
            )}
            {activePage === 'denials' && <AccessDenialsView csrf={session.csrf_token} />}
            {activePage === 'credentials' && (
              <CredentialsView session={session} locale={sessionState.locale} />
            )}
          </React.Suspense>
        </ViewErrorBoundary>
      </ConsoleShell>

      <CommandDialog
        open={quickOpen}
        onOpenChange={setQuickOpen}
        groups={[
          {
            heading: 'quick_open.group_pages',
            commands: USER_PAGES.map((page) => ({
              id: page.id,
              value: pageSearchValue('user', page),
              name: pageLabel(page),
              run: () => {
                if (page.id === 'browser') updateSelection({ bucket: null, tableName: null });
                if (page.id === 'files') updateSelection({ shareId: null });
                if (page.id === 'registry') updateSelection({ repo: null });
                if (page.id === 'volumes') updateSelection({ volumeId: null });
                navigate(page.id);
              },
            })),
          },
          {
            heading: 'quick_open.group_buckets',
            commands: inventory.buckets.map((bucket) => ({
              id: bucket,
              value: `bucket s3 ${bucket}`,
              name: bucket,
              code: true,
              hint: 'S3',
              run: () => show('browser', { bucket, tableName: null }),
            })),
          },
          {
            heading: 'quick_open.group_shares',
            commands: inventory.shares.map((share) => ({
              id: share.id,
              value: `share file nfs webdav ${share.name} ${share.id}`,
              name: share.name,
              hint: 'NFS',
              run: () => show('files', { shareId: share.id }),
            })),
          },
          {
            heading: 'quick_open.group_repos',
            commands: inventory.repos.map((repo) => ({
              id: repo,
              value: `oci registry repo ${repo}`,
              name: repo,
              code: true,
              hint: 'OCI',
              run: () => show('registry', { repo }),
            })),
          },
          {
            heading: 'quick_open.group_user_tables',
            commands: inventory.tables.map((table) => ({
              id: table.name,
              value: `user table vector ${table.name}`,
              name: table.name,
              code: true,
              hint: t('quick_open.tag_table'),
              run: () => show('browser', { tableName: table.name, bucket: null }),
            })),
          },
          {
            heading: 'quick_open.group_volumes',
            commands: inventory.volumes.map((volume) => ({
              id: volume.id,
              value: `volume csi pvc ${volume.id} ${volume.pvc_name ?? ''}`,
              name: volume.pvc_name || volume.id,
              code: true,
              hint: 'CSI',
              run: () => show('volumes', { volumeId: volume.id }),
            })),
          },
        ]}
      />
    </>
  );
}

export function UserApp() {
  return <SessionBoundary>{(state) => <UserConsoleApp sessionState={state} />}</SessionBoundary>;
}
