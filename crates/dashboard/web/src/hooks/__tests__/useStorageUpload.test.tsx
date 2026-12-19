import { act, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { useStorageUpload } from '@/hooks/useStorageUpload';
import * as api from '@/lib/api';
import type { UploadSession } from '@/lib/types';
import { resumableUpload } from '@/lib/upload';
import { FilesView } from '@/views/user/FilesView';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  uploadFile: vi.fn(),
  uploadCommand: vi.fn(),
  getShares: vi.fn(),
  getUserUsage: vi.fn(),
  containerCommand: vi.fn(),
  listFiles: vi.fn(),
}));

vi.mock('@/lib/upload', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/upload')>()),
  resumableUpload: vi.fn(),
}));

const threshold = 8 * 1024 * 1024;
const session: UploadSession = {
  id: 'pending-upload',
  path: 'original/report.txt',
  status: 'open',
  part_bytes: threshold,
  expires_at: 0,
  source: {
    name: 'report.txt',
    size: 1,
    modified: 0,
    fingerprint: 'test-fingerprint',
    content_type: 'text/plain',
  },
};

function mockFile(size: number) {
  const file = new File(['x'], 'report.txt', { type: 'text/plain', lastModified: 0 });
  // Exercise boundary sizes without allocating large test blobs.
  Object.defineProperty(file, 'size', { value: size });
  return file;
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function expectIdle(uploads: ReturnType<typeof useStorageUpload>) {
  expect(uploads.uploadBusy).toBe(false);
  expect(uploads.uploadProgress).toBeNull();
  expect(uploads.uploadStatusText).toBe('');
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(api.uploadFile).mockResolvedValue(undefined);
  vi.mocked(resumableUpload).mockResolvedValue(session);
});

describe.each(['objects', 'files'] as const)('storage upload lifecycle (%s)', (kind) => {
  const target = { csrf: 'csrf', kind, share: 'storage', path: 'folder/report.txt' };

  it.each([
    { size: threshold - 1, resumable: true, maxBytes: 0, transport: 'direct' },
    { size: threshold, resumable: true, maxBytes: threshold, transport: 'direct' },
    { size: threshold + 1, resumable: true, maxBytes: threshold + 1, transport: 'resumable' },
    { size: threshold + 1, resumable: false, maxBytes: 0, transport: 'direct' },
    { size: threshold + 1, resumable: true, maxBytes: threshold, transport: 'none' },
  ])('dispatches $transport for size=$size, resumable=$resumable, max=$maxBytes', async ({
    size,
    resumable,
    maxBytes,
    transport,
  }) => {
    const onReload = vi.fn().mockResolvedValue(undefined);
    const { result } = renderHook(
      () => useStorageUpload({ canDispatch: () => true, onReload, locale: 'en' }),
      { wrapper: NotificationProvider },
    );
    const file = mockFile(size);
    await act(async () => result.current.performUpload(file, { target, maxBytes, resumable }));

    expect(api.uploadFile).toHaveBeenCalledTimes(transport === 'direct' ? 1 : 0);
    expect(resumableUpload).toHaveBeenCalledTimes(transport === 'resumable' ? 1 : 0);
    if (transport === 'direct') {
      expect(api.uploadFile).toHaveBeenCalledWith(
        target.share, target.path, file, target.csrf, expect.objectContaining({ kind }),
      );
    } else if (transport === 'resumable') {
      expect(resumableUpload).toHaveBeenCalledWith(target, file, expect.objectContaining({
        signal: expect.any(AbortSignal),
      }));
    }
    expect(onReload).toHaveBeenCalledTimes(transport === 'none' ? 0 : 1);
    expectIdle(result.current);
    expect(screen.getByText(transport === 'none' ? /report.txt exceeds/ : 'report.txt uploaded.'))
      .toBeInTheDocument();
  });

  it.each([false, true])('keeps single-flight ownership until cancellation settles (resumable=%s)', async (resumable) => {
    const first = deferred<UploadSession>();
    const second = deferred<UploadSession>();
    const reload = deferred<void>();
    const onReload = vi.fn().mockReturnValue(reload.promise);
    if (resumable) {
      vi.mocked(resumableUpload).mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    } else {
      vi.mocked(api.uploadFile).mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    }
    const { result } = renderHook(
      () => useStorageUpload({ canDispatch: () => true, onReload, locale: 'en' }),
      { wrapper: NotificationProvider },
    );
    const file = mockFile(threshold + 1);
    const idle = result.current;
    const options = { target, resumable };
    let owner!: Promise<void>;
    act(() => {
      owner = idle.performUpload(file, options);
      void idle.performUpload(file, options);
      void idle.discardUpload(target, session.id);
      idle.cancelUpload();
    });
    const transfer = resumable ? resumableUpload : api.uploadFile;
    function calls(index: number) {
      const multipart = vi.mocked(resumableUpload).mock.calls[index]?.[2];
      const direct = vi.mocked(api.uploadFile).mock.calls[index]?.[4];
      return {
        signal: multipart?.signal ?? direct?.signal,
        progress: (ratio: number) => {
          if (multipart) multipart.onProgress!(ratio, 'Part saved');
          else direct?.onProgress!(ratio);
        },
      };
    }
    const canceled = calls(0);
    expect(transfer).toHaveBeenCalledTimes(1);
    expect(api.uploadCommand).not.toHaveBeenCalled();
    expect(canceled.signal?.aborted).toBe(true);
    expect(result.current.uploadBusy).toBe(true);
    act(() => canceled.progress(0.32));
    expect(result.current.uploadProgress).toBe(32);
    await act(async () => idle.performUpload(file, options));
    expect(transfer).toHaveBeenCalledTimes(1);
    await act(async () => {
      first.reject(new DOMException('Canceled', 'AbortError'));
      await owner;
    });
    expectIdle(result.current);
    expect(onReload).not.toHaveBeenCalled();
    expect(screen.getByText(kind === 'objects' ? 'Upload paused or canceled.' : 'Upload canceled.'))
      .toBeInTheDocument();

    act(() => { owner = idle.performUpload(file, options); });
    const active = calls(1);
    act(() => {
      active.progress(0.57);
      canceled.progress(1);
    });
    expect(result.current.uploadProgress).toBe(57);
    expect(active.signal?.aborted).toBe(false);
    await act(async () => second.resolve(session));
    expect(onReload).toHaveBeenCalledTimes(1);
    expect(result.current.uploadBusy).toBe(true);
    await act(async () => idle.performUpload(file, options));
    expect(transfer).toHaveBeenCalledTimes(2);
    await act(async () => {
      reload.resolve(undefined);
      await owner;
    });
    act(() => active.progress(1));
    expectIdle(result.current);
  });

  it('clears failed transfers and rejects stale dispatches without losing retry ability', async () => {
    const onReload = vi.fn().mockResolvedValue(undefined);
    const canDispatch = vi.fn().mockReturnValue(false);
    const { result } = renderHook(
      () => useStorageUpload({ canDispatch, onReload, locale: 'en' }),
      { wrapper: NotificationProvider },
    );
    const file = mockFile(1);
    await act(async () => result.current.performUpload(file, { target }));
    expect(api.uploadFile).not.toHaveBeenCalled();
    expectIdle(result.current);

    canDispatch.mockReturnValue(true);
    vi.mocked(api.uploadFile).mockRejectedValueOnce(new Error('network failed'));
    await act(async () => result.current.performUpload(file, { target }));
    expect(screen.getByText(kind === 'objects' ? 'Upload failed for report.txt.' : 'Failed to upload report.txt.'))
      .toBeInTheDocument();
    expect(onReload).not.toHaveBeenCalled();
    expectIdle(result.current);

    await act(async () => result.current.performUpload(file, { target }));
    expect(api.uploadFile).toHaveBeenCalledTimes(2);
    expect(onReload).toHaveBeenCalledTimes(1);
    expectIdle(result.current);
  });
});

it('dispatches FilesView uploads to the current directory and keeps cancel wired to the active transfer', async () => {
  vi.mocked(api.getShares).mockResolvedValue({
    shares: [{ id: 'share', name: 'share', host: 'localhost', port: 2049, read_only: false }],
  });
  vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
  vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
  vi.mocked(api.listFiles).mockResolvedValue({ entries: [], can_upload: true, resumable: true });
  const transfer = deferred<UploadSession>();
  vi.mocked(resumableUpload).mockReturnValueOnce(transfer.promise);
  const { container } = render(
    <TooltipProvider>
      <NotificationProvider>
        <FilesView
          csrfToken="csrf"
          locale="en"
          selectedShareId="share"
          onSelectShareId={vi.fn()}
        />
      </NotificationProvider>
    </TooltipProvider>,
  );
  await screen.findByRole('button', { name: 'Upload' });
  const path = screen.getByLabelText('Directory path');
  fireEvent.change(path, { target: { value: '/nested/folder/' } });
  fireEvent.submit(path.closest('form')!);
  await waitFor(() => expect(api.listFiles).toHaveBeenLastCalledWith(
    { share: 'share', path: 'nested/folder', after: null },
    { csrf: 'csrf', signal: expect.any(AbortSignal) },
  ));
  const upload = await screen.findByRole('button', { name: 'Upload' });
  const file = mockFile(threshold + 1);
  fireEvent.change(container.querySelector('input[type="file"]')!, { target: { files: [file] } });
  expect(resumableUpload).toHaveBeenCalledWith(
    { csrf: 'csrf', kind: 'files', share: 'share', path: 'nested/folder/report.txt' },
    file,
    expect.objectContaining({ signal: expect.any(AbortSignal) }),
  );
  const options = vi.mocked(resumableUpload).mock.calls[0][2]!;
  act(() => options.onProgress!(0.4, 'Part saved'));
  expect(screen.getByRole('progressbar', { name: 'Upload' })).toHaveAttribute('value', '40');
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(options.signal?.aborted).toBe(true);
  expect(upload).toBeDisabled();
  await act(async () => transfer.reject(new DOMException('Canceled', 'AbortError')));
  expect(upload).toBeEnabled();
  expect(screen.queryByRole('progressbar', { name: 'Upload' })).not.toBeInTheDocument();
  expect(screen.getByText('Upload canceled.')).toBeInTheDocument();
  expect(api.listFiles).toHaveBeenCalledTimes(2);
});
