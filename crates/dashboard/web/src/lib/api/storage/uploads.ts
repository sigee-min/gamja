import type { UploadStatusResponse } from '../../types';
import { ApiError, apiErrorFromBody, jsonPost, type RequestOptions } from '../client';

export interface UploadContext {
  csrf: string;
  kind: 'objects' | 'files';
  share: string;
  path: string;
}

interface XhrUploadConfig {
  url: string;
  body: Blob;
  headers: Record<string, string>;
  abortMessage: string;
  networkErrorStatus: (xhrStatus: number) => number;
  signal?: AbortSignal;
  onProgress?: (event: ProgressEvent) => void;
}

function sendXhrUpload({
  url,
  body,
  headers,
  abortMessage,
  networkErrorStatus,
  signal,
  onProgress,
}: XhrUploadConfig): Promise<unknown> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException(abortMessage, 'AbortError'));
      return;
    }

    const xhr = new XMLHttpRequest();
    const abort = () => xhr.abort();
    const finish = () => signal?.removeEventListener('abort', abort);

    xhr.open('POST', url);
    xhr.withCredentials = true;
    xhr.timeout = 600_000;
    xhr.responseType = 'json';
    for (const [key, value] of Object.entries(headers)) {
      xhr.setRequestHeader(key, value);
    }

    if (onProgress) {
      xhr.upload.onprogress = onProgress;
    }

    xhr.onload = () => {
      finish();
      if (xhr.status >= 200 && xhr.status < 300) resolve(xhr.response);
      else reject(apiErrorFromBody(xhr.status, xhr.response));
    };
    xhr.onerror = xhr.ontimeout = () => {
      finish();
      reject(new ApiError(networkErrorStatus(xhr.status)));
    };
    xhr.onabort = () => {
      finish();
      reject(new DOMException(abortMessage, 'AbortError'));
    };

    signal?.addEventListener('abort', abort, { once: true });
    xhr.send(body);
  });
}

export function uploadFile(
  share: string,
  path: string,
  file: File,
  csrf: string,
  {
    kind = 'files',
    expectedVersion = null,
    signal,
    onProgress,
  }: {
    kind?: 'files' | 'objects';
    expectedVersion?: string | null;
    signal?: AbortSignal;
    onProgress?: (ratio: number) => void;
  } = {},
): Promise<unknown> {
  const headers: Record<string, string> = {
    'X-CSRF-Token': csrf,
    'Content-Type': file.type || 'application/octet-stream',
  };
  if (expectedVersion) {
    headers['If-Match'] = `"${expectedVersion}"`;
  }

  return sendXhrUpload({
    url: `/console/api/user/${kind}/upload?${new URLSearchParams({ share, path })}`,
    body: file,
    headers,
    abortMessage: 'Upload canceled',
    networkErrorStatus: () => 0,
    signal,
    onProgress: onProgress
      ? (e) => {
          if (e.lengthComputable && e.total > 0) onProgress(e.loaded / e.total);
        }
      : undefined,
  });
}

export type UploadCommandOperation = 'begin' | 'status' | 'complete' | 'abort' | 'list';

export function uploadCommand<T = UploadStatusResponse>(
  ctx: UploadContext,
  operation: UploadCommandOperation,
  extra: Record<string, unknown> = {},
  options: RequestOptions = {},
): Promise<T> {
  return jsonPost<T>(
    '/console/api/user/uploads/command',
    {
      operation,
      kind: ctx.kind === 'objects' ? 'bucket' : 'share',
      share: ctx.share,
      path: ctx.path,
      ...extra,
    },
    ctx.csrf,
    {
      timeoutMs: operation === 'complete' ? 600_000 : 12_000,
      ...options,
    },
  );
}

export function sendUploadPart(
  ctx: UploadContext,
  id: string,
  partNumber: number,
  blob: Blob,
  checksumBase64: string,
  { signal, onProgress }: { signal?: AbortSignal; onProgress?: (loaded: number) => void } = {},
): Promise<unknown> {
  return sendXhrUpload({
    url:
      '/console/api/user/uploads/part?' +
      new URLSearchParams({
        kind: ctx.kind === 'objects' ? 'bucket' : 'share',
        share: ctx.share,
        path: ctx.path,
        id,
        number: String(partNumber),
      }),
    body: blob,
    headers: {
      'X-CSRF-Token': ctx.csrf,
      'X-Content-SHA256': checksumBase64,
      'Content-Type': 'application/octet-stream',
    },
    abortMessage: 'Upload paused',
    networkErrorStatus: (status) => status || 503,
    signal,
    onProgress: onProgress
      ? (e) => {
          if (e.lengthComputable) onProgress(e.loaded);
        }
      : undefined,
  });
}
