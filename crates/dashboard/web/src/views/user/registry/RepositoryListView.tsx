import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import * as React from 'react';
import { ChevronRight, Layers, Package, Plus, RefreshCw, Search } from 'lucide-react';
import { CursorPaginationBar, cursorEmptyMessage } from '@/components/shared/PaginationBar';
import type { CursorNavigation } from '@/hooks/useCursorPage';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { formatUsageBytes } from '@/lib/format';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { t } from '@/lib/i18n';
import type { Locale, RegistryQueryResponse, UserUsageResponse } from '@/lib/types';

interface RepositoryListViewProps {
  csrfToken: string;
  locale: Locale;
  repoData: RegistryQueryResponse | null;
  usage: UserUsageResponse | null;
  prefixInput: string;
  loadingRepos: boolean;
  reposError: Error | null;
  reposUpdatedAt: number | null;
  reposNavigation: CursorNavigation;
  onRefreshRepos: () => Promise<void>;
  usageError: Error | null;
  createRepoOpen: boolean;
  newRepoName: string;
  busy: boolean;
  mountOpen: boolean;
  mountTargetRepo: string | null;
  mountTargetRef: string;
  onPrefixInputChange: (val: string) => void;
  onSelectRepo: (repo: string | null) => void;
  onLoadRepos: (prefix: string) => Promise<void>;
  onCreateRepoOpenChange: (open: boolean) => void;
  onNewRepoNameChange: (val: string) => void;
  onCreateRepo: (event: React.FormEvent) => void;
  onMountOpenChange: (open: boolean) => void;
  onOpenMount: (repo: string) => void;
}

export function RepositoryListView({
  csrfToken,
  locale,
  repoData,
  usage,
  prefixInput,
  loadingRepos,
  reposError,
  reposUpdatedAt,
  reposNavigation,
  onRefreshRepos,
  usageError,
  createRepoOpen,
  newRepoName,
  busy,
  mountOpen,
  mountTargetRepo,
  mountTargetRef,
  onPrefixInputChange,
  onSelectRepo,
  onLoadRepos,
  onCreateRepoOpenChange,
  onNewRepoNameChange,
  onCreateRepo,
  onMountOpenChange,
  onOpenMount,
}: RepositoryListViewProps) {
  const prefixLabel =
    repoData?.can_catalog === false
      ? t('registry.open_by_name', undefined, locale)
      : t('registry.filter_prefix', undefined, locale);
  const repos = (repoData?.items ?? []).filter((x): x is string => typeof x === 'string');

  return (
    <div className="space-y-4">
      {repoData && reposError && (
        <StaleNotice
          error={reposError}
          subject={t('registry.repos_subject', undefined, locale)}
          updatedAt={reposUpdatedAt}
          onRetry={() => void onRefreshRepos()}
          retrying={loadingRepos}
        />
      )}
      {usageError && !reposError && (
        <StaleNotice
          error={usageError}
          subject={t('registry.usage_subject', undefined, locale)}
          updatedAt={null}
          onRetry={() => void onRefreshRepos()}
          retrying={loadingRepos}
        />
      )}
      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('registry.oci_repositories', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (repoData?.can_catalog === false && prefixInput.trim()) {
                  onSelectRepo(prefixInput.trim());
                } else {
                  void onLoadRepos(prefixInput);
                }
              }}
              className="flex items-center gap-2"
            >
              <div className="relative w-56">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink3" />
                <Input
                  value={prefixInput}
                  onChange={(e) => onPrefixInputChange(e.target.value)}
                  aria-label={prefixLabel}
                  placeholder={prefixLabel}
                  className="pl-8 text-sm"
                />
              </div>
              <Button type="submit" variant="secondary" size="sm" icon={Search}>
                {repoData?.can_catalog === false
                  ? t('files.open', undefined, locale)
                  : t('user.search', undefined, locale)}
              </Button>
            </form>

            {repoData?.can_create && (
              <Button variant="primary" size="sm" onClick={() => onCreateRepoOpenChange(true)} icon={Plus}>
                {t('user.new_repo', undefined, locale)}
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void onRefreshRepos()}
              disabled={loadingRepos}
              icon={RefreshCw}
            >
              {t('nav.refresh', undefined, locale)}
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('registry.col_repository', undefined, locale)}</TableHead>
              <TableHead>{t('user.col_logical_usage', undefined, locale)}</TableHead>
              <TableHead>{t('registry.col_endpoint', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {repoData && !repoData.configured ? (
              <TableEmptyRow
                colSpan={4}
                message={t('empty.registry_unconfigured', undefined, locale)}
              />
            ) : repos.length === 0 ? (
              <TableStateRow
                colSpan={4}
                subject={t('registry.repos_subject', undefined, locale)}
                loading={loadingRepos}
                error={repoData ? null : reposError}
                emptyMessage={cursorEmptyMessage(
                  reposNavigation,
                  t('registry.empty', undefined, locale),
                  locale,
                )}
                onRetry={() => void onRefreshRepos()}
              />
            ) : (
              repos.map((repo) => {
                const sp = usage?.spaces.find((u) => u.kind === 'registry' && u.name === repo);
                return (
                  <TableRow key={repo}>
                    <TableCell>
                      <button
                        type="button"
                        onClick={() => onSelectRepo(repo)}
                        className="inline-flex items-center gap-2 font-code text-sm font-medium text-ink hover:underline"
                      >
                        <Package className="h-3.5 w-3.5 text-ink3" />
                        <span>{repo}</span>
                        <ChevronRight className="h-3.5 w-3.5 text-ink3" />
                      </button>
                    </TableCell>
                    <TableCell className="text-sm tabular-nums">
                      {formatUsageBytes(sp?.logical_bytes ?? null, sp?.truncated)}
                    </TableCell>
                    <TableCell className="font-code text-sm text-ink3">
                      {repoData?.endpoint || '-'}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => onOpenMount(repo)}
                        aria-label={t('registry.mount_aria', { name: repo }, locale)}
                        icon={Layers}
                      >
                        {t('projections.mount_action', undefined, locale)}
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <CursorPaginationBar
          navigation={reposNavigation}
          locale={locale}
          ariaLabel={t('registry.repos_pagination', undefined, locale)}
        />
      </Card>

      <ProjectionMountSection
        csrfToken={csrfToken}
        locale={locale}
        sourceKind="oci_repository_tag"
        defaultTarget={
          mountTargetRepo
            ? { kind: 'oci_repository_tag', bucketOrRepo: mountTargetRepo, prefixOrRef: mountTargetRef }
            : null
        }
        mountOpen={mountOpen}
        onMountOpenChange={onMountOpenChange}
      />

      <Dialog open={createRepoOpen} onOpenChange={onCreateRepoOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_repo', undefined, locale)}</DialogTitle>
            <DialogDescription>{t('registry.create_desc', undefined, locale)}</DialogDescription>
          </DialogHeader>
          <form onSubmit={onCreateRepo} className="space-y-3">
            <Input
              value={newRepoName}
              onChange={(e) => onNewRepoNameChange(e.target.value)}
              placeholder="org/app-service"
              required
              autoComplete="off"
            />
            <DialogFooter>
              <Button variant="secondary" onClick={() => onCreateRepoOpenChange(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button type="submit" variant="primary" disabled={busy || !newRepoName.trim()}>
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
