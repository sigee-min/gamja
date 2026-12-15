import { act, renderHook } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import * as api from '@/lib/api';
import type { UploadSession } from '@/lib/types';
import { resumableUpload } from '@/lib/upload';
import { useBucketUploads } from '@/views/user/useBucketUploads';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    uploadCommand: vi.fn(),
    uploadFile: vi.fn(),
  };
});

vi.mock('@/lib/upload', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/upload')>()),
  resumableUpload: vi.fn(),
}));

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function pendingSession(id: string, path: string): UploadSession {
  return {
    id,
    path,
    status: 'open',
    part_bytes: 1024,
    expires_at: 1_900_000_000,
    source: { name: path, size: 4, modified: 0, fingerprint: 'abc', content_type: 'text/plain' },
  };
}

describe('Bucket uploads', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('admits only one operation even before rerender and retains ownership through reload', async () => {
    const transfer = deferred<UploadSession>();
    const reload = deferred<void>();
    const session = pendingSession('up-1', 'first.txt');
    const file = new File(['data'], 'first.txt');
    vi.mocked(resumableUpload).mockReturnValueOnce(transfer.promise);
    const onReloadObjects = vi.fn().mockReturnValue(reload.promise);
    const { result } = renderHook(() => useBucketUploads({
      csrfToken: 'csrf-user',
      selectedBucket: 'ml-data',
      prefix: '',
      catalogPage: { buckets: ['ml-data'], prefixes: [], objects: [], resumable: true },
      onReloadObjects,
      canDispatch: () => true,
    }), { wrapper: NotificationProvider });

    const idle = result.current;
    let owner!: Promise<void>;
    act(() => {
      owner = idle.performUpload(file, session);
      void idle.performUpload(file);
      void idle.performUpload(file, pendingSession('up-2', 'second.txt'));
      void idle.handleDiscardUpload(session);
      idle.cancelUpload();
    });
    expect(resumableUpload).toHaveBeenCalledTimes(1);
    expect(api.uploadFile).not.toHaveBeenCalled();
    expect(api.uploadCommand).not.toHaveBeenCalled();
    expect(vi.mocked(resumableUpload).mock.calls[0][2]?.signal?.aborted).toBe(true);
    expect(result.current.uploadBusy).toBe(true);
    await act(async () => transfer.resolve(session));
    expect(onReloadObjects).toHaveBeenCalledTimes(1);
    expect(result.current.uploadBusy).toBe(true);
    await act(async () => {
      await idle.performUpload(file);
      await idle.handleDiscardUpload(session);
    });
    expect(api.uploadFile).not.toHaveBeenCalled();
    expect(api.uploadCommand).not.toHaveBeenCalled();
    await act(async () => {
      reload.resolve(undefined);
      await owner;
    });
    expect(result.current.uploadBusy).toBe(false);
    expect(result.current.uploadProgress).toBeNull();

    const discard = deferred<Awaited<ReturnType<typeof api.uploadCommand>>>();
    vi.mocked(api.uploadCommand).mockReturnValueOnce(discard.promise);
    act(() => {
      owner = idle.handleDiscardUpload(session);
      void idle.handleDiscardUpload(session);
      void idle.performUpload(file, session);
      void idle.performUpload(file);
    });
    expect(api.uploadCommand).toHaveBeenCalledTimes(1);
    expect(resumableUpload).toHaveBeenCalledTimes(1);
    expect(api.uploadFile).not.toHaveBeenCalled();
    expect(result.current.uploadBusy).toBe(true);
    expect(result.current.uploadProgress).toBeNull();
    await act(async () => {
      discard.reject(new Error('Discard failed'));
      await owner;
    });
    expect(result.current.uploadBusy).toBe(false);
    vi.mocked(api.uploadFile).mockResolvedValueOnce(undefined);
    await act(async () => idle.performUpload(file));
    expect(api.uploadFile).toHaveBeenCalledTimes(1);
    expect(result.current.uploadBusy).toBe(false);
  });
});
