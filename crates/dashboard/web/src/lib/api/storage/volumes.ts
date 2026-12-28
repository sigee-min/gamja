import type {
  UserVolumesResponse,
  VolumeSnapshot,
  VolumeSnapshotsResponse,
} from '../../types';
import { fetchJson, jsonPost, type RequestOptions } from '../client';

const BASE = '/console/api/user/volumes';
const snapshotsUrl = (volumeId: string) => `${BASE}/${encodeURIComponent(volumeId)}/snapshots`;

export const getUserVolumes = (options?: RequestOptions) =>
  fetchJson<UserVolumesResponse>(BASE, options);

export const getUserVolumeSnapshots = (volumeId: string, options?: RequestOptions) =>
  fetchJson<VolumeSnapshotsResponse>(snapshotsUrl(volumeId), options);

export const createUserVolumeSnapshot = (
  volumeId: string,
  name: string,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<VolumeSnapshot>(snapshotsUrl(volumeId), { name }, csrf, options);

export const restoreUserVolumeSnapshot = (
  volumeId: string,
  snapId: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<unknown>(
    `${snapshotsUrl(volumeId)}/${encodeURIComponent(snapId)}/restore`,
    {},
    csrf,
    options,
  );
