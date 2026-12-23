import { t } from '@/lib/i18n';
import * as React from 'react';
import { parseAsOfMs } from '@/lib/asOf';
import { useNotifications } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { useResource } from '@/hooks/useResource';
import {
  createAdminBranch,
  deleteAdminBranch,
  diffAdminBranches,
  listAdminBranches,
  mergeAdminBranch,
  toError,
  type Settled,
} from '@/lib/api';
import type {
  BranchDiffEntry,
  BranchScopeKind,
  MergeReport,
  MergeStrategy,
} from '@/lib/types';

export interface CreateBranchInput {
  branchId: string;
  parentBranch: string;
  scopeKind: BranchScopeKind;
  scopeTarget: string;
  asOfRaw: string;
}

// Request the existing server cap explicitly (MAX_BRANCH_DIFF_LIMIT in contracts::branch).
// The same bound drives the dialog's potentially-incomplete warning.
export const BRANCH_DIFF_REQUEST_LIMIT = 1000;

type DiffState = {
  entries: Settled<BranchDiffEntry[]> | null;
  loading: boolean;
};

type MergeOutcome =
  | { kind: 'committed' }
  | { kind: 'conflict'; report: MergeReport }
  | { kind: 'failed' };

export function useAdminBranches(csrfToken: string, refreshSignal = 0) {
  const { done, failed } = useNotifications();
  const branchResource = useResource((options) => listAdminBranches(undefined, options), [], {
    pollKey: refreshSignal,
  });
  const { reload: loadBranches } = branchResource;
  const metadataReady = branchResource.status === 'ready' && !branchResource.refreshing;
  const [busy, setBusy] = React.useState(false);
  const [diff, setDiff] = React.useState<DiffState>({ entries: null, loading: false });
  const diffReq = useLatestRequest();

  const createBranch = React.useCallback(
    async (input: CreateBranchInput): Promise<boolean> => {
      if (!input.branchId.trim() || !input.scopeTarget.trim() || busy || !metadataReady) return false;
      const parsedAsOf = parseAsOfMs(input.asOfRaw);
      if (parsedAsOf.kind === 'invalid') return false;
      const operation = {
        action: t('adminDataView.branches.create'),
        target: input.branchId.trim(),
      };
      setBusy(true);
      try {
        await createAdminBranch(
          {
            branch_id: input.branchId.trim(),
            ...(input.parentBranch !== 'main' ? { parent_branch: input.parentBranch } : {}),
            scope: { kind: input.scopeKind, target: input.scopeTarget.trim() },
            ...(parsedAsOf.kind === 'valid'
              ? { as_of: { kind: 'timestamp_ms', value: parsedAsOf.value } }
              : {}),
          },
          csrfToken,
        );
        done(operation);
        await loadBranches();
        return true;
      } catch (err) {
        failed(operation, err);
        return false;
      } finally {
        setBusy(false);
      }
    },
    [busy, csrfToken, loadBranches, metadataReady, done, failed],
  );

  const runDiff = React.useCallback(
    async (source: string, target: string) => {
      if (!metadataReady) return;
      setDiff({ entries: null, loading: true });
      await diffReq.run(
        () =>
          diffAdminBranches(
            { source_branch: source, target_branch: target, limit: BRANCH_DIFF_REQUEST_LIMIT },
            csrfToken,
          ),
        (res) => setDiff({ entries: { ok: true, value: res.entries }, loading: false }),
        (err) => setDiff({ entries: { ok: false, error: toError(err) }, loading: false }),
      );
    },
    [csrfToken, diffReq, metadataReady],
  );

  const mergeBranch = React.useCallback(
    async (
      sourceBranch: string,
      strategy: MergeStrategy,
    ): Promise<MergeOutcome> => {
      if (busy || !metadataReady) return { kind: 'failed' };
      const operation = {
        action: t('adminDataView.branches.merge'),
        target: `${sourceBranch} → main`,
        mode: t(`adminDataView.branches.strategy_${strategy}`),
      };
      setBusy(true);
      try {
        const report = await mergeAdminBranch(
          {
            source_branch: sourceBranch,
            target_branch: 'main',
            strategy,
          },
          csrfToken,
        );
        // A successful HTTP response can report conflicts without committing the merge.
        if (report.committed_generation == null) {
          failed(operation, null, { note: t('adminDataView.branches.not_merged') });
          return { kind: 'conflict', report };
        }
        done(operation);
        await loadBranches();
        return { kind: 'committed' };
      } catch (err) {
        failed(operation, err);
        return { kind: 'failed' };
      } finally {
        setBusy(false);
      }
    },
    [busy, csrfToken, loadBranches, metadataReady, done, failed],
  );

  const deleteBranch = React.useCallback(
    async (branchId: string): Promise<boolean> => {
      if (busy || !metadataReady) return false;
      const operation = { action: t('adminDataView.branches.delete'), target: branchId };
      setBusy(true);
      try {
        await deleteAdminBranch(branchId, csrfToken);
        done(operation);
        await loadBranches();
        return true;
      } catch (err) {
        failed(operation, err);
        return false;
      } finally {
        setBusy(false);
      }
    },
    [busy, csrfToken, loadBranches, metadataReady, done, failed],
  );

  return {
    branchResource,
    metadataReady,
    busy,
    diffEntries: diff.entries,
    diffLoading: diff.loading,
    createBranch,
    runDiff,
    mergeBranch,
    deleteBranch,
  };
}
