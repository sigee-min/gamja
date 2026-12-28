import type {
  BranchDiffResponse,
  BranchRef,
  BranchScope,
  CreateBranchRequest,
  DiffBranchRequest,
  MergeBranchRequest,
  MergeReport,
} from '../../types';
import { fetchRequiredArray, jsonPost, withQuery, type RequestOptions } from '../client';

const BASE = '/console/api/admin/branches';

export const listAdminBranches = (scope?: BranchScope, options?: RequestOptions): Promise<BranchRef[]> =>
  fetchRequiredArray<BranchRef>(
    withQuery(BASE, scope ? { kind: scope.kind, target: scope.target } : undefined),
    'branches',
    options,
  );

export const createAdminBranch = (
  payload: CreateBranchRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<BranchRef>(BASE, payload, csrf, options);

export const diffAdminBranches = (
  payload: DiffBranchRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<BranchDiffResponse>(`${BASE}/diff`, payload, csrf, options);

export const mergeAdminBranch = (
  payload: MergeBranchRequest,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<MergeReport>(`${BASE}/merge`, payload, csrf, options);

export const deleteAdminBranch = (branchId: string, csrf: string, options?: RequestOptions) =>
  jsonPost<{ deleted: boolean; branch_id: string }>(
    `${BASE}/delete`,
    { branch_id: branchId },
    csrf,
    options,
  );
