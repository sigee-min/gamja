import { sha256 } from '@noble/hashes/sha2.js';
import { RequestTimeoutError, sendUploadPart, uploadCommand, type UploadContext } from './api';
import type {
  UploadSession,
  UploadSessionStatus,
  UploadSource,
  UploadStatusResponse,
} from './types';

const HASH_CHUNK_BYTES = 1024 * 1024;
const STATUS_POLL_REQUEST_TIMEOUT_MS = 12_000;
export const DEFAULT_COMPLETION_POLL_INTERVAL_MS = 1_000;
export const DEFAULT_COMPLETION_WAIT_TIMEOUT_MS = 60_000;

export class SourceMismatchError extends Error {
  constructor(message = 'Select the original file.') {
    super(message);
    this.name = 'SourceMismatchError';
  }
}

export type UploadSessionErrorCode = 'failed' | 'aborting' | 'unexpected_open';

export class UploadSessionError extends Error {
  readonly code: UploadSessionErrorCode;
  readonly session: UploadSession;

  constructor(code: UploadSessionErrorCode, session: UploadSession, message: string) {
    super(message);
    this.name = 'UploadSessionError';
    this.code = code;
    this.session = session;
  }
}

export class UploadPublicationPendingError extends Error {
  readonly session: UploadSession;

  constructor(
    session: UploadSession,
    message = 'Publication is still in progress. Refresh later to verify completion.',
  ) {
    super(message);
    this.name = 'UploadPublicationPendingError';
    this.session = session;
  }
}

export function assertUploadSessionStatus(status: unknown): UploadSessionStatus {
  switch (status) {
    case 'open':
    case 'completing':
    case 'done':
    case 'failed':
    case 'aborting':
      return status;
    default:
      throw new Error(`Unexpected upload session status: ${String(status)}`);
  }
}

function createAbortError(signal?: AbortSignal): unknown {
  if (signal?.reason instanceof DOMException && signal.reason.name === 'AbortError') {
    return signal.reason;
  }
  if (signal?.reason !== undefined && (signal.reason as { name?: unknown })?.name !== 'AbortError') {
    return signal.reason;
  }
  return new DOMException('Upload canceled', 'AbortError');
}

function waitWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(createAbortError(signal));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function base64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function hex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export interface HashRangeOptions {
  signal?: AbortSignal;
  full?: ReturnType<typeof sha256.create>;
  onRead?: (offset: number) => void;
}

export async function hashRange(
  file: Blob,
  start: number,
  end: number,
  { signal, full, onRead }: HashRangeOptions = {},
): Promise<Uint8Array> {
  const hash = sha256.create();
  try {
    for (let offset = start; offset < end; offset += HASH_CHUNK_BYTES) {
      signal?.throwIfAborted();
      const slice = file.slice(offset, Math.min(end, offset + HASH_CHUNK_BYTES));
      const chunk = new Uint8Array(await slice.arrayBuffer());
      signal?.throwIfAborted();
      hash.update(chunk);
      full?.update(chunk);
      onRead?.(offset + chunk.length);
      await waitWithSignal(0, signal);
    }
    return hash.digest();
  } finally {
    hash.destroy();
  }
}

export async function computeSourceFingerprint(
  file: File,
  signal?: AbortSignal,
): Promise<UploadSource> {
  const hash = sha256.create();
  try {
    hash.update(new TextEncoder().encode(JSON.stringify([file.name, file.size, file.lastModified])));
    await hashRange(file, 0, Math.min(file.size, HASH_CHUNK_BYTES), { signal, full: hash });
    if (file.size > HASH_CHUNK_BYTES) {
      await hashRange(file, Math.max(HASH_CHUNK_BYTES, file.size - HASH_CHUNK_BYTES), file.size, {
        signal,
        full: hash,
      });
    }
    return {
      name: file.name,
      size: file.size,
      modified: file.lastModified,
      fingerprint: hex(hash.digest()),
      content_type: file.type || 'application/octet-stream',
    };
  } finally {
    hash.destroy();
  }
}

export interface MonitorPublicationOptions {
  signal?: AbortSignal;
  onProgress?: (ratio: number, statusText: string) => void;
  pollIntervalMs?: number;
  completionTimeoutMs?: number;
  waitBeforeFirstPoll?: boolean;
}

export async function monitorUploadPublication(
  ctx: UploadContext,
  initialSession: UploadSession,
  {
    signal,
    onProgress,
    pollIntervalMs = DEFAULT_COMPLETION_POLL_INTERVAL_MS,
    completionTimeoutMs = DEFAULT_COMPLETION_WAIT_TIMEOUT_MS,
    waitBeforeFirstPoll = false,
  }: MonitorPublicationOptions = {},
): Promise<UploadSession> {
  const intervalMs = Math.max(1, pollIntervalMs);
  const timeoutMs = Math.max(0, completionTimeoutMs);
  const deadline = Date.now() + timeoutMs;
  let latestSession = initialSession;
  let shouldWait = waitBeforeFirstPoll;

  for (;;) {
    signal?.throwIfAborted();
    if (shouldWait) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new UploadPublicationPendingError(latestSession);
      }
      await waitWithSignal(Math.min(intervalMs, remaining), signal);
    }
    shouldWait = true;

    signal?.throwIfAborted();
    const remainingForRequest = deadline - Date.now();
    if (remainingForRequest <= 0) {
      throw new UploadPublicationPendingError(latestSession);
    }

    let state: UploadStatusResponse;
    try {
      state = await uploadCommand<UploadStatusResponse>(
        ctx,
        'status',
        { id: latestSession.id },
        {
          signal,
          timeoutMs: Math.min(STATUS_POLL_REQUEST_TIMEOUT_MS, remainingForRequest),
        },
      );
    } catch (err) {
      if (signal?.aborted) {
        throw createAbortError(signal);
      }
      if (err instanceof RequestTimeoutError) {
        throw new UploadPublicationPendingError(latestSession);
      }
      throw err;
    }
    latestSession = state.session;
    const status = assertUploadSessionStatus(latestSession.status);

    switch (status) {
      case 'done':
        onProgress?.(1, 'Upload complete');
        return latestSession;
      case 'failed':
        throw new UploadSessionError(
          'failed',
          latestSession,
          'Publication failed. Refresh and review this upload.',
        );
      case 'aborting':
        throw new UploadSessionError(
          'aborting',
          latestSession,
          'Upload is being discarded. Refresh and start a new upload if needed.',
        );
      case 'open':
        throw new UploadSessionError(
          'unexpected_open',
          latestSession,
          'Upload returned to open state during publication. Refresh and review this upload.',
        );
      case 'completing': {
        onProgress?.(1, 'Verifying and publishing');
        if (deadline - Date.now() <= 0) {
          throw new UploadPublicationPendingError(latestSession);
        }
        break;
      }
      default: {
        const exhaustive: never = status;
        throw new Error(`Unexpected upload session status: ${String(exhaustive)}`);
      }
    }
  }
}

export interface TransferOptions {
  session?: UploadSession;
  expectedVersion?: string | null;
  signal?: AbortSignal;
  onProgress?: (ratio: number, statusText: string) => void;
  pollIntervalMs?: number;
  completionTimeoutMs?: number;
}

export async function resumableUpload(
  ctx: UploadContext,
  file: File,
  {
    session: initialSession,
    expectedVersion,
    signal,
    onProgress,
    pollIntervalMs,
    completionTimeoutMs,
  }: TransferOptions = {},
): Promise<UploadSession> {
  const selected = await computeSourceFingerprint(file, signal);
  let session = initialSession;
  if (
    session &&
    (['name', 'size', 'modified', 'fingerprint'] as const).some(
      (k) => session!.source[k] !== selected[k],
    )
  ) {
    throw new SourceMismatchError('Select the original file.');
  }
  if (!session) {
    const started = await uploadCommand<{ session: UploadSession }>(
      ctx,
      'begin',
      { source: selected, expected_version: expectedVersion || null },
      { signal },
    );
    session = started.session;
  }

  const parts = new Map<number, { number: number; size: number; sha256: string }>();
  let after: number | null = 0;
  do {
    const page: UploadStatusResponse = await uploadCommand<UploadStatusResponse>(
      ctx,
      'status',
      { id: session.id, after_part: after },
      { signal },
    );
    session = page.session;
    const status = assertUploadSessionStatus(session.status);
    switch (status) {
      case 'done':
        onProgress?.(1, 'Upload complete');
        return session;
      case 'completing':
        onProgress?.(1, 'Verifying and publishing');
        return monitorUploadPublication(ctx, session, {
          signal,
          onProgress,
          pollIntervalMs,
          completionTimeoutMs,
          waitBeforeFirstPoll: true,
        });
      case 'failed':
        throw new UploadSessionError(
          'failed',
          session,
          'Publication failed. Refresh and review this upload.',
        );
      case 'aborting':
        throw new UploadSessionError(
          'aborting',
          session,
          'Upload is being discarded. Refresh and start a new upload if needed.',
        );
      case 'open':
        break;
      default: {
        const exhaustive: never = status;
        throw new Error(`Unexpected upload session status: ${String(exhaustive)}`);
      }
    }
    for (const part of page.parts) {
      parts.set(part.number, part);
    }
    after = page.next_part;
  } while (after !== null);

  let confirmed = [...parts.values()].reduce((acc, p) => acc + p.size, 0);
  const full = sha256.create();
  try {
    for (let n = 1, start = 0; start < file.size; n++, start += session.part_bytes) {
      const end = Math.min(file.size, start + session.part_bytes);
      const known = parts.get(n);
      onProgress?.(
        file.size > 0 ? confirmed / file.size : 0,
        known ? 'Verifying saved parts' : 'Hashing part',
      );
      const checksum = base64(await hashRange(file, start, end, { signal, full }));
      if (known) {
        if (known.size !== end - start || known.sha256 !== checksum) {
          throw new SourceMismatchError(
            'Saved parts differ from the selected file. Discard this upload before starting again.',
          );
        }
      } else {
        onProgress?.(file.size > 0 ? confirmed / file.size : 0, `Uploading part ${n}`);
        await sendUploadPart(ctx, session.id, n, file.slice(start, end), checksum, {
          signal,
          onProgress: (loaded) =>
            onProgress?.(
              file.size > 0 ? (confirmed + loaded) / file.size : 0,
              `Uploading part ${n}`,
            ),
        });
        confirmed += end - start;
        onProgress?.(file.size > 0 ? confirmed / file.size : 1, 'Part saved');
      }
    }

    onProgress?.(1, 'Verifying and publishing');
    await uploadCommand(
      ctx,
      'complete',
      { id: session.id, sha256: base64(full.digest()) },
      { signal },
    );
    return await monitorUploadPublication(ctx, session, {
      signal,
      onProgress,
      pollIntervalMs,
      completionTimeoutMs,
      waitBeforeFirstPoll: false,
    });
  } finally {
    full.destroy();
  }
}
