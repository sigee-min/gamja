import type { CreateProjectionRequest, ProjectionRef } from '../../types';
import { fetchRequiredArray, jsonPost, withQuery, type RequestOptions } from '../client';

type ProjectionSourceKind = 's3_bucket' | 'oci_repository_tag';

function createProjectionApi(scopePrefix: 'admin' | 'user') {
  const base = `/console/api/${scopePrefix}/projections`;
  return {
    list: (
      sourceKind?: ProjectionSourceKind,
      options?: RequestOptions,
    ): Promise<ProjectionRef[]> =>
      fetchRequiredArray<ProjectionRef>(
        withQuery(base, { source_kind: sourceKind }),
        'projections',
        options,
      ),
    create: (payload: CreateProjectionRequest, csrf: string, options?: RequestOptions) =>
      jsonPost<ProjectionRef>(`${base}/create`, payload, csrf, options),
    remove: (projectionId: string, csrf: string, options?: RequestOptions) =>
      jsonPost<{ deleted: boolean; projection_id: string }>(
        `${base}/${encodeURIComponent(projectionId)}/delete`,
        {},
        csrf,
        options,
      ),
  };
}

const adminProjections = /*#__PURE__*/ createProjectionApi('admin');
const userProjections = /*#__PURE__*/ createProjectionApi('user');

export const listAdminProjections = adminProjections.list;
export const deleteAdminProjection = adminProjections.remove;

export const listUserProjections = userProjections.list;
export const createUserProjection = userProjections.create;
export const deleteUserProjection = userProjections.remove;
