import type {
  BranchDiffResponse,
  BranchRef,
  BranchScope,
  CreateBranchRequest,
  DiffBranchRequest,
  MergeBranchRequest,
  MergeReport,
} from '../../types';
import { fetchRequiredArray, jsonPost, type RequestOptions } from '../client';

function branchQueryString(scope?: BranchScope): string {
  if (!scope) return '';
  const qs = new URLSearchParams({ kind: scope.kind, target: scope.target });
  return `?${qs.toString()}`;
}

function createAdminBranchApi() {
  const base = '/console/api/admin/branches';
  return {
    list: (scope?: BranchScope, options?: RequestOptions): Promise<BranchRef[]> =>
      fetchRequiredArray<BranchRef>(
        `${base}${branchQueryString(scope)}`,
        'branches',
        options,
      ),
    create: (payload: CreateBranchRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<BranchRef>(base, payload, csrf, options),
    diff: (payload: DiffBranchRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<BranchDiffResponse>(`${base}/diff`, payload, csrf, options),
    merge: (payload: MergeBranchRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<MergeReport>(`${base}/merge`, payload, csrf, options),
    remove: (branchId: string, csrf: string, options?: RequestOptions) =>
      jsonPost<{ deleted: boolean; branch_id: string }>(
        `${base}/delete`,
        { branch_id: branchId },
        csrf,
        options,
      ),
  };
}

const adminBranches = createAdminBranchApi();

export const listAdminBranches = adminBranches.list;
export const createAdminBranch = adminBranches.create;
export const diffAdminBranches = adminBranches.diff;
export const mergeAdminBranch = adminBranches.merge;
export const deleteAdminBranch = adminBranches.remove;
