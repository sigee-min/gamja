import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { PropsWithChildren } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import type { FileListResponse } from '@/lib/types';
import { FilesView } from '@/views/user/FilesView';

const toast = vi.hoisted(() => vi.fn());
vi.mock('@/components/shared/notifications', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/components/shared/notifications')>()),
  useToast: () => ({ toast }),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    containerCommand: vi.fn(),
    getShares: vi.fn(),
    getUserEndpoints: vi.fn(),
    getUserUsage: vi.fn(),
    listFiles: vi.fn(),
    uploadCommand: vi.fn(),
  };
});

function Providers({ children }: PropsWithChildren) {
  return (
    <TooltipProvider>
      <NotificationProvider>{children}</NotificationProvider>
    </TooltipProvider>
  );
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('Browser load, error, stale, and empty states (#1351)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserUsage).mockResolvedValue({
      summary: {
        total_logical_bytes: 0,
        total_stored_bytes: 0,
        total_items: 0,
        bucket_logical_bytes: 0,
        share_logical_bytes: 0,
        registry_logical_bytes: 0,
        bucket_count: 1,
        share_count: 1,
        registry_count: 0,
        truncated: false,
        captured_at_ms: 1_700_000_000_000,
      },
      spaces: [],
    });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: false });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'http://localhost:8000' });
    vi.mocked(api.getShares).mockResolvedValue({
      shares: [{ id: 'share-1', name: 'shared-docs', host: 'localhost', port: 2049, read_only: false }],
      webdav_endpoint: null,
      webdav_shares: [],
    });
  });

  describe('FilesView / ShareDirectoryPanel', () => {
    it('keeps directory errors visible inline, preserves stale entries on refresh failure, and shows empty only on success', async () => {
      vi.mocked(api.listFiles)
        .mockRejectedValueOnce(new api.ApiError(500, 'dir read failed'))
        .mockResolvedValueOnce({ entries: [] })
        .mockResolvedValueOnce({
          entries: [
            {
              name: 'notes.txt',
              kind: 'file',
              size: 42,
              mode: 0o644,
              uid: 1000,
              gid: 1000,
              modified_unix_seconds: 1_700_000_000,
            },
          ],
        })
        .mockRejectedValueOnce(new api.ApiError(503, 'dir refresh timeout'));

      render(
        <FilesView
          csrfToken="csrf-user"
          locale="en"
          selectedShareId="share-1"
          onSelectShareId={vi.fn()}
        />,
        { wrapper: Providers },
      );

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent('Could not load Files');
      expect(screen.queryByText('This directory is empty.')).not.toBeInTheDocument();
      expect(toast).not.toHaveBeenCalled();

      // Retry returns a successful zero-row directory.
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
      expect(await screen.findByText('This directory is empty.')).toBeInTheDocument();
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();

      // Refresh loads a file entry, then next refresh fails -> stale entry + StaleNotice.
      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      expect(await screen.findByText('notes.txt')).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      const staleFilesText = await screen.findByText(/Files could not be refreshed\./);
      expect(staleFilesText.closest('[role="status"]')).not.toBeNull();
      expect(screen.getByText('notes.txt')).toBeInTheDocument();
      expect(toast).not.toHaveBeenCalled();
    });

    it('drops stale directory failure responses after navigating to another path', async () => {
      const slowRoot = deferred<FileListResponse>();
      vi.mocked(api.listFiles).mockImplementation(async (params) => {
        if (!params.path) return slowRoot.promise;
        return {
          entries: [
            {
              name: 'inside.txt',
              kind: 'file',
              size: 12,
              mode: 0o644,
              uid: 0,
              gid: 0,
              modified_unix_seconds: 1_700_000_000,
            },
          ],
        };
      });

      render(
        <FilesView
          csrfToken="csrf-user"
          locale="en"
          selectedShareId="share-1"
          onSelectShareId={vi.fn()}
        />,
        { wrapper: Providers },
      );

      const pathInput = screen.getByLabelText('Directory path');
      fireEvent.change(pathInput, { target: { value: 'docs' } });
      fireEvent.submit(pathInput.closest('form')!);

      expect(await screen.findByText('inside.txt')).toBeInTheDocument();

      slowRoot.reject(new api.ApiError(500, 'stale root error'));
      await waitFor(() => {
        expect(screen.getByText('inside.txt')).toBeInTheDocument();
      });
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      expect(screen.queryByRole('status')).not.toBeInTheDocument();
    });
  });
});
