import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { validateBrowserFolderName } from '@/components/shared/browserFolderName';
import { FileActionDialogs } from '@/components/user/files/FileActionDialogs';
import { ShareDirectoryPanel } from '@/components/user/files/ShareDirectoryPanel';
import * as api from '@/lib/api';

const toast = vi.hoisted(() => vi.fn());
vi.mock('@/components/shared/notifications', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/components/shared/notifications')>()),
  useToast: () => ({ toast }),
}));
vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  mkdir: vi.fn(),
}));

interface ToolbarState {
  canMkdir: boolean;
  canUpload: boolean;
  loading: boolean;
  uploadProgress: number | null;
  uploadStatusText: string;
}

const idle: ToolbarState = {
  canMkdir: true,
  canUpload: true,
  loading: false,
  uploadProgress: null,
  uploadStatusText: '',
};

function browserActions() {
  return {
    onNavigate: vi.fn(),
    onOpenMkdir: vi.fn(),
    onUploadFile: vi.fn<(file: File) => Promise<void>>().mockResolvedValue(undefined),
    onCancelUpload: vi.fn(),
    onRefresh: vi.fn().mockResolvedValue(undefined),
  };
}

function browser(state: ToolbarState, actions: ReturnType<typeof browserActions>) {
  const { onNavigate, ...controls } = actions;
  const upload = {
    uploadProgress: state.uploadProgress,
    uploadStatusText: state.uploadStatusText,
  };
  return (
    <ShareDirectoryPanel
      share={{ id: 'share-id', name: 'share', host: 'localhost', port: 2049, read_only: false }}
      selectedShareId="share-id"
      dirPath="parent/child"
      pathInput="parent/child"
      onPathInputChange={vi.fn()}
      onNavigatePath={onNavigate}
      fileList={{ entries: [], can_upload: state.canUpload, can_mkdir: state.canMkdir }}
      loadingEntries={state.loading}
      entriesError={null}
      entriesUpdatedAt={null}
      entryNavigation={{
        page: 1,
        hasNext: false,
        hasPrevious: false,
        canAdvance: false,
        first: vi.fn(),
        previous: vi.fn(),
        next: vi.fn(),
      }}
      locale="en"
      onBackToShares={vi.fn()}
      onRenameEntry={vi.fn()}
      onDeleteEntry={vi.fn()}
      {...controls}
      {...upload}
    />
  );
}

describe('files browser upload controls', () => {
  it('opens the chooser, resets before dispatch, and accepts reselecting the same file', async () => {
    const user = userEvent.setup();
    const actions = browserActions();
    const { container } = render(browser(idle, actions));
    const input = container.querySelector<HTMLInputElement>('input[type="file"]')!;
    const click = vi.spyOn(input, 'click');
    fireEvent.click(screen.getByRole('button', { name: 'Upload' }));
    expect(click).toHaveBeenCalledTimes(1);
    click.mockRestore();

    const valuesAtDispatch: string[] = [];
    actions.onUploadFile.mockImplementation(async () => {
      valuesAtDispatch.push(input.value);
    });
    const file = new File(['data'], 'sample.txt', { type: 'text/plain' });
    await user.upload(input, file);
    await user.upload(input, file);
    expect(actions.onUploadFile.mock.calls).toEqual([[file], [file]]);
    expect(valuesAtDispatch).toEqual(['', '']);
    expect(input.files).toHaveLength(0);

    fireEvent.change(input, { target: { files: [] } });
    expect(actions.onUploadFile).toHaveBeenCalledTimes(2);
  });

  it('keeps progress named and cancellable at zero and completion, independently of upload permission', () => {
    const actions = browserActions();
    const { container, rerender } = render(browser(idle, actions));
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled();

    rerender(browser({ ...idle, uploadProgress: 0, uploadStatusText: 'Preparing' }, actions));
    expect(screen.getByRole('button', { name: 'Upload' })).toBeDisabled();
    const progress = screen.getByRole('progressbar', { name: 'Upload' });
    expect(progress).toHaveAttribute('value', '0');
    expect(progress).toHaveAttribute('max', '100');
    expect(screen.getByText('0%')).toBeInTheDocument();
    expect(screen.getByText('Preparing')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(actions.onCancelUpload).toHaveBeenCalledTimes(1);

    rerender(browser({ ...idle, canUpload: false, uploadProgress: 100, uploadStatusText: 'Finishing' }, actions));
    expect(screen.queryByRole('button', { name: 'Upload' })).not.toBeInTheDocument();
    expect(container.querySelector('input[type="file"]')).toBeNull();
    expect(screen.getByRole('progressbar', { name: 'Upload' })).toHaveAttribute('value', '100');
    expect(screen.getByText('100%')).toBeInTheDocument();
    expect(screen.getByText('Finishing')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(actions.onCancelUpload).toHaveBeenCalledTimes(2);

    rerender(browser(idle, actions));
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled();
  });

  it('preserves scope-specific navigation, independent permission and refresh behavior', () => {
    const actions = browserActions();
    const { rerender } = render(browser({ ...idle, canUpload: false }, actions));
    expect(screen.queryByRole('button', { name: 'Upload' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'New folder' }));
    expect(actions.onOpenMkdir).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'parent' }));
    expect(actions.onNavigate).toHaveBeenCalledWith('parent');
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(actions.onRefresh).toHaveBeenCalledTimes(1);

    rerender(browser({ ...idle, canMkdir: false, loading: true }, actions));
    expect(screen.queryByRole('button', { name: 'New folder' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled();
  });
});

describe('browser folder-name validation', () => {
  it.each(['', ' \t\n '])('treats %j as empty', (value) => {
    expect(validateBrowserFolderName(value)).toEqual({ kind: 'empty' });
  });

  it.each(['/', '  ////  ', 'a/b', '//a/b//', 'a//b'])('rejects %j', (value) => {
    expect(validateBrowserFolderName(value)).toEqual({ kind: 'invalid' });
  });

  it.each([
    ['folder', 'folder'],
    ['  //folder name///  ', 'folder name'],
    ['///한글///', '한글'],
    ['/ name /', ' name '],
    // Keep backend-specific checks out of this browser form validator.
    ['.', '.'],
    ['..', '..'],
    ['a\\b', 'a\\b'],
  ])('normalizes %j to %j without changing backend validation', (value, name) => {
    expect(validateBrowserFolderName(value)).toEqual({ kind: 'valid', name });
  });
});

function folderDialog(parent: string) {
  const onOpenChange = vi.fn();
  const onReload = vi.fn().mockResolvedValue(undefined);
  render(
    <FileActionDialogs
      selectedShareId="share-id"
      dirPath={parent}
      csrfToken="csrf"
      locale="en"
      mkdirOpen
      onMkdirOpenChange={onOpenChange}
      renameTarget={null}
      onRenameTargetChange={vi.fn()}
      deleteEntryTarget={null}
      onDeleteEntryTargetChange={vi.fn()}
      onReloadDirectory={onReload}
    />,
  );
  return {
    input: screen.getByPlaceholderText('folder-name'),
    create: screen.getByRole('button', { name: 'Create' }),
    onOpenChange,
    onReload,
  };
}

describe('files folder creation', () => {
  beforeEach(() => {
    vi.mocked(api.mkdir).mockReset();
    toast.mockClear();
  });

  it('ignores blank submissions and reports invalid nonblank names without dispatching', () => {
    const { input, create, onOpenChange, onReload } = folderDialog('parent');
    fireEvent.change(input, { target: { value: '   ' } });
    expect(create).toBeDisabled();
    fireEvent.submit(input.closest('form')!);
    expect(toast).not.toHaveBeenCalled();

    for (const value of ['///', 'a/b']) {
      fireEvent.change(input, { target: { value } });
      expect(create).toBeEnabled();
      fireEvent.click(create);
      expect(toast).toHaveBeenLastCalledWith('Enter a single folder name.', 'error');
      expect(input).toHaveValue(value);
    }
    expect(api.mkdir).not.toHaveBeenCalled();
    expect(onOpenChange).not.toHaveBeenCalled();
    expect(onReload).not.toHaveBeenCalled();
  });

  it.each(['', 'parent/child'])('dispatches the existing mkdir contract at %j', async (parent) => {
    vi.mocked(api.mkdir).mockResolvedValue({});
    const { input, create, onOpenChange, onReload } = folderDialog(parent);
    fireEvent.change(input, { target: { value: '  //folder///  ' } });
    fireEvent.click(create);
    expect(api.mkdir).toHaveBeenCalledExactlyOnceWith(
      'share-id',
      parent ? `${parent}/folder` : 'folder',
      'csrf',
      'files',
    );
    await waitFor(() => expect(onReload).toHaveBeenCalledTimes(1));
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(input).toHaveValue('');
    expect(toast).toHaveBeenCalledWith('Folder created.', 'success');
  });

  it('keeps the original name for retry after a failed mkdir and prevents busy submissions', async () => {
    let reject!: (reason: Error) => void;
    const pending = new Promise<never>((_, rejectPromise) => {
      reject = rejectPromise;
    });
    vi.mocked(api.mkdir).mockReturnValueOnce(pending).mockResolvedValueOnce({});
    const { input, create, onOpenChange, onReload } = folderDialog('parent');
    fireEvent.change(input, { target: { value: '//folder/' } });
    fireEvent.click(create);
    expect(create).toBeDisabled();
    fireEvent.submit(input.closest('form')!);
    expect(api.mkdir).toHaveBeenCalledTimes(1);

    await act(async () => reject(new Error('mkdir failed')));
    expect(toast).toHaveBeenCalledWith('Failed to create folder.', 'error');
    expect(input).toHaveValue('//folder/');
    expect(create).toBeEnabled();
    expect(onOpenChange).not.toHaveBeenCalled();
    expect(onReload).not.toHaveBeenCalled();

    fireEvent.click(create);
    await waitFor(() => expect(onReload).toHaveBeenCalledTimes(1));
    expect(api.mkdir).toHaveBeenCalledTimes(2);
    expect(api.mkdir).toHaveBeenLastCalledWith('share-id', 'parent/folder', 'csrf', 'files');
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });
});
