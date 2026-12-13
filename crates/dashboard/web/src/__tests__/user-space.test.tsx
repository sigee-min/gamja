import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import { PendingUploadsCard } from '@/components/user/buckets/PendingUploadsCard';
import { parseSharePosix, ShareActionDialogs } from '@/components/user/files/ShareActionDialogs';
import {
  buildUpdateItemPatch,
  extractNonKeyAttributes,
} from '@/components/user/tables/TableItemDialogs';
import * as api from '@/lib/api';
import type {
  BranchRef,
  FileListResponse,
  Locale,
  RegistryManifestDetail,
  TableOverviewView,
} from '@/lib/types';
import {
  computeSourceFingerprint,
  describeUploadSessionPhase,
  hashRange,
  monitorUploadPublication,
  resumableUpload,
  UploadPublicationPendingError,
  UploadSessionError,
} from '@/lib/upload';
import { BucketsView } from '@/views/user/BucketsView';
import { CredentialsView } from '@/views/user/CredentialsView';
import { FilesView } from '@/views/user/FilesView';
import { RegistryView } from '@/views/user/RegistryView';
import { ManifestDetailView } from '@/views/user/registry/ManifestDetailView';
import { UserTablesView } from '@/views/user/UserTablesView';
import { UserVolumesView } from '@/views/user/UserVolumesView';
import {
  formatK8sStorageQuantity,
  VolumeK8sYamlCards,
} from '@/views/user/volumes/VolumeK8sYamlCards';
import { UserWebhooksView } from '@/views/user/UserWebhooksView';
import { SAMPLE_TABLE, USER_SESSION } from './fixtures';
import { storageListWireResponse } from './storageListWireFixture';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getBucketQuotaIlmSummary: vi.fn(),
    copyUserObject: vi.fn(),
    presignUserObject: vi.fn(),
    getUserTables: vi.fn(),
    getUserEndpoints: vi.fn(),
    listUserBranches: vi.fn().mockResolvedValue([]),
    queryUserTableItems: vi.fn(),
    putUserTableItem: vi.fn(),
    updateUserTableItem: vi.fn(),
    deleteUserTableItem: vi.fn(),
    userHybridSearchTable: vi.fn(),
    getShares: vi.fn(),
    listFiles: vi.fn(),
    renameUserFile: vi.fn(),
    mkdir: vi.fn(),
    storageCommand: vi.fn(),
    uploadFile: vi.fn(),
    getRegistry: vi.fn(),
    createUserRepository: vi.fn(),
    getUserVolumes: vi.fn(),
    getUserVolumeSnapshots: vi.fn(),
    createUserVolumeSnapshot: vi.fn(),
    restoreUserVolumeSnapshot: vi.fn(),
    getUserWebhooks: vi.fn(),
    upsertUserWebhook: vi.fn(),
    getUserWebhookDlq: vi.fn(),
    replayUserWebhookDlq: vi.fn(),
    issueUserStsCredentials: vi.fn(),
    uploadCommand: vi.fn(),
    sendUploadPart: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

describe('Share creation POSIX input', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.containerCommand).mockResolvedValue({});
  });

  it.each([
    ['1000', '1000', '0775', { uid: 1000, gid: 1000, mode: 0o775 }],
    ['0', '0', '0000', { uid: 0, gid: 0, mode: 0 }],
    ['4294967295', '4294967295', '0777', { uid: 4294967295, gid: 4294967295, mode: 0o777 }],
    ['00042', '17', '64', { uid: 42, gid: 17, mode: 0o64 }],
  ])('parses complete valid values %s / %s / %s', (uid, gid, mode, values) => {
    expect(parseSharePosix(uid, gid, mode)).toEqual({ ok: true, values });
  });

  it.each([
    '', ' ', '-1', '+1', '1.5', '1e3', '0x10', '1000x', ' 1', '1 ', '1\n',
    '4294967296', '9007199254740993', '１２',
  ])('rejects invalid decimal IDs (%j) in either field', (invalid) => {
    expect(parseSharePosix(invalid, '1000', '0775')).toEqual({ ok: false, field: 'uid' });
    expect(parseSharePosix('1000', invalid, '0775')).toEqual({ ok: false, field: 'gid' });
  });

  it.each([
    '', ' ', '-1', '+7', '0775x', '0780', '8', '7.5', '7e1', '0o775',
    ' 775', '775 ', '775\n', '1000', '1777', '777777777777777777',
  ])('rejects invalid or out-of-policy octal mode (%j)', (invalid) => {
    expect(parseSharePosix('1000', '1000', invalid)).toEqual({ ok: false, field: 'mode' });
  });

  function renderCreateDialog(locale: 'en' | 'ko' = 'en') {
    const onCreateOpenChange = vi.fn();
    const onRefresh = vi.fn().mockResolvedValue(undefined);
    wrap(
      <ShareActionDialogs
        createOpen
        onCreateOpenChange={onCreateOpenChange}
        deleteTarget={null}
        onDeleteTargetChange={vi.fn()}
        csrfToken="csrf-user"
        locale={locale}
        onRefresh={onRefresh}
      />,
    );
    const dialog = within(screen.getByRole('dialog'));
    fireEvent.change(dialog.getByPlaceholderText('team-files'), { target: { value: 'team-files' } });
    return { dialog, onCreateOpenChange, onRefresh };
  }

  it('dispatches the visible initial defaults without a separate fallback', async () => {
    const user = userEvent.setup();
    const { dialog, onCreateOpenChange, onRefresh } = renderCreateDialog();
    expect(dialog.getByLabelText('UID')).toHaveValue('1000');
    expect(dialog.getByLabelText('GID')).toHaveValue('1000');
    expect(dialog.getByLabelText('Mode')).toHaveValue('0775');
    await user.click(dialog.getByRole('button', { name: 'Create' }));
    expect(api.containerCommand).toHaveBeenCalledExactlyOnceWith(
      {
        operation: 'create', kind: 'share', name: 'team-files',
        uid: 1000, gid: 1000, mode: 0o775, read_only: false,
      },
      'csrf-user',
    );
    await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
    expect(onCreateOpenChange).toHaveBeenCalledWith(false);
  });

  it.each([
    ['0', '0', '0000', { uid: 0, gid: 0, mode: 0 }],
    ['4294967295', '4294967295', '0777', { uid: 4294967295, gid: 4294967295, mode: 0o777 }],
  ])('dispatches explicit boundary values %s / %s / %s unchanged', async (uid, gid, mode, values) => {
    const user = userEvent.setup();
    const { dialog, onRefresh } = renderCreateDialog();
    fireEvent.change(dialog.getByLabelText('UID'), { target: { value: uid } });
    fireEvent.change(dialog.getByLabelText('GID'), { target: { value: gid } });
    fireEvent.change(dialog.getByLabelText('Mode'), { target: { value: mode } });
    await user.click(dialog.getByRole('button', { name: 'Create' }));
    expect(api.containerCommand).toHaveBeenCalledExactlyOnceWith(
      { operation: 'create', kind: 'share', name: 'team-files', ...values, read_only: false },
      'csrf-user',
    );
    await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
  });

  it.each([
    ['UID', '', 'UID must be a decimal integer from 0 to 4294967295.'],
    ['UID', '1e3', 'UID must be a decimal integer from 0 to 4294967295.'],
    ['GID', '', 'GID must be a decimal integer from 0 to 4294967295.'],
    ['GID', '4294967296', 'GID must be a decimal integer from 0 to 4294967295.'],
    ['Mode', '', 'Mode must be an octal integer from 0000 to 0777.'],
    ['Mode', '0775junk', 'Mode must be an octal integer from 0000 to 0777.'],
    ['Mode', '1000', 'Mode must be an octal integer from 0000 to 0777.'],
  ])('shows an inline error and does not dispatch invalid %s (%j)', async (field, invalid, message) => {
    const user = userEvent.setup();
    const { dialog, onCreateOpenChange, onRefresh } = renderCreateDialog();
    const input = dialog.getByLabelText(field);
    fireEvent.change(input, { target: { value: invalid } });
    await user.click(dialog.getByRole('button', { name: 'Create' }));
    expect(dialog.getByRole('alert')).toHaveTextContent(message);
    expect(input).toHaveValue(invalid);
    expect(api.containerCommand).not.toHaveBeenCalled();
    expect(onCreateOpenChange).not.toHaveBeenCalled();
    expect(onRefresh).not.toHaveBeenCalled();
  });

  it('localizes validation errors and allows a corrected submission', async () => {
    const user = userEvent.setup();
    const { dialog, onRefresh } = renderCreateDialog('ko');
    const mode = dialog.getByLabelText('모드');
    fireEvent.change(mode, { target: { value: '0899' } });
    await user.click(dialog.getByRole('button', { name: '생성' }));
    expect(dialog.getByRole('alert')).toHaveTextContent('모드는 0000부터 0777까지의 8진수 정수여야 합니다.');
    expect(api.containerCommand).not.toHaveBeenCalled();

    fireEvent.change(mode, { target: { value: '0' } });
    await user.click(dialog.getByRole('button', { name: '생성' }));
    expect(api.containerCommand).toHaveBeenCalledExactlyOnceWith(
      { operation: 'create', kind: 'share', name: 'team-files', uid: 1000, gid: 1000, mode: 0, read_only: false },
      'csrf-user',
    );
    await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
  });
});

describe('UpdateItem SET patch editor', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE], can_create: true });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });
    vi.mocked(api.updateUserTableItem).mockResolvedValue({ ok: true });
  });

  it('keeps tagged values exact through the editor and excludes untouched attributes', () => {
    const item = {
      pk: { N: '9007199254740993' },
      sk: { B: 'AP8=' },
      label: { S: 'old' },
      exact: { N: '9007199254740993.123456789' },
      tags: { SS: ['a', 'b'] },
      numbers: { NS: ['9007199254740993'] },
      blobs: { BS: ['AQ=='] },
      nested: { M: { list: { L: [{ BOOL: true }, { NULL: true }, { B: 'AP8=' }] } } },
      dense: { V: [0.25, 1.5] },
      sparse: { SV: [[7, 0.5]] },
      multi: { MV: [[0.25, 0.5]] },
    };
    const text = JSON.stringify(extractNonKeyAttributes(item, SAMPLE_TABLE), null, 2);
    const edited = JSON.parse(text) as Record<string, unknown>;
    expect(edited).toEqual(extractNonKeyAttributes(item, SAMPLE_TABLE));
    edited.label = { S: 'new' };
    expect(buildUpdateItemPatch(edited, item, SAMPLE_TABLE)).toEqual({
      ok: true,
      key: { pk: item.pk, sk: item.sk },
      updates: { label: edited.label },
      updatedFields: ['label'],
    });
  });

  it('extracts only non-key attributes and emits only explicit SET changes', () => {
    const item = {
      pk: 'doc#1',
      sk: 'v1',
      body: 'before',
      status: 'draft',
      meta: { a: 1, b: [2, 3] },
    };
    expect(extractNonKeyAttributes(item, SAMPLE_TABLE)).toEqual({
      body: 'before',
      status: 'draft',
      meta: { a: 1, b: [2, 3] },
    });

    // Unchanged nested object with reordered keys is not emitted; only changed/added fields are sent.
    expect(
      buildUpdateItemPatch(
        { body: 'after', status: 'draft', meta: { b: [2, 3], a: 1 }, priority: 2 },
        item,
        SAMPLE_TABLE,
      ),
    ).toEqual({
      ok: true,
      key: { pk: 'doc#1', sk: 'v1' },
      updates: { body: 'after', priority: 2 },
      updatedFields: ['body', 'priority'],
    });

    // Setting an attribute explicitly to null is a valid SET update, distinct from omission.
    expect(
      buildUpdateItemPatch(
        { body: null, status: 'draft', meta: { a: 1, b: [2, 3] } },
        item,
        SAMPLE_TABLE,
      ),
    ).toEqual({
      ok: true,
      key: { pk: 'doc#1', sk: 'v1' },
      updates: { body: null },
      updatedFields: ['body'],
    });
  });

  it('rejects key changes, included read-only keys, omitted attributes, no-ops, and missing targets', () => {
    const item = { pk: 'doc#1', sk: 'v1', body: 'before', status: 'draft' };

    expect(
      buildUpdateItemPatch({ pk: 'doc#2', body: 'before', status: 'draft' }, item, SAMPLE_TABLE),
    ).toEqual({ ok: false, reason: 'key_change', fields: ['pk'] });

    expect(
      buildUpdateItemPatch({ sk: 'v2', body: 'before', status: 'draft' }, item, SAMPLE_TABLE),
    ).toEqual({ ok: false, reason: 'key_change', fields: ['sk'] });

    expect(
      buildUpdateItemPatch({ pk: 'doc#1', body: 'after', status: 'draft' }, item, SAMPLE_TABLE),
    ).toEqual({ ok: false, reason: 'key_included', fields: ['pk'] });

    expect(buildUpdateItemPatch({ body: 'after' }, item, SAMPLE_TABLE)).toEqual({
      ok: false,
      reason: 'omitted_attributes',
      fields: ['status'],
    });

    expect(buildUpdateItemPatch({}, item, SAMPLE_TABLE)).toEqual({
      ok: false,
      reason: 'omitted_attributes',
      fields: ['body', 'status'],
    });

    expect(buildUpdateItemPatch({ body: 'before', status: 'draft' }, item, SAMPLE_TABLE)).toEqual({
      ok: false,
      reason: 'no_changes',
      fields: [],
    });

    expect(buildUpdateItemPatch({ body: 'after' }, null, SAMPLE_TABLE)).toEqual({
      ok: false,
      reason: 'missing_target',
      fields: [],
    });

    // Key-only item rejects empty patch and allows adding a new non-key attribute.
    const keyOnly = { pk: 'doc#1', sk: 'v1' };
    expect(buildUpdateItemPatch({}, keyOnly, SAMPLE_TABLE)).toEqual({
      ok: false,
      reason: 'no_changes',
      fields: [],
    });
    expect(buildUpdateItemPatch({ note: 'new' }, keyOnly, SAMPLE_TABLE)).toEqual({
      ok: true,
      key: { pk: 'doc#1', sk: 'v1' },
      updates: { note: 'new' },
      updatedFields: ['note'],
    });
  });

  it('handles numeric keys and special prototype-named key schemas safely', () => {
    const numericTable: TableOverviewView = {
      ...SAMPLE_TABLE,
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: { name: 'revision', kind: 'N' },
    };
    const numericItem = { tenant_id: 'acme', revision: 0, body: 'v0' };
    // String "0" mismatches numeric key 0 -> rejected as key_change.
    expect(
      buildUpdateItemPatch({ revision: '0', body: 'v1' }, numericItem, numericTable),
    ).toEqual({ ok: false, reason: 'key_change', fields: ['revision'] });

    const protoTable: TableOverviewView = {
      ...SAMPLE_TABLE,
      partition_key: { name: '__proto__', kind: 'S' },
      sort_key: { name: 'constructor', kind: 'S' },
    };
    const protoItem = Object.fromEntries([
      ['__proto__', 'part-a'],
      ['constructor', 'sort-1'],
      ['body', 'before'],
    ]);
    expect(
      buildUpdateItemPatch(
        JSON.parse('{"__proto__":"part-b","body":"after"}') as Record<string, unknown>,
        protoItem,
        protoTable,
      ),
    ).toEqual({ ok: false, reason: 'key_change', fields: ['__proto__'] });
    expect(
      buildUpdateItemPatch(
        JSON.parse('{"body":"after"}') as Record<string, unknown>,
        protoItem,
        protoTable,
      ),
    ).toEqual({
      ok: true,
      key: Object.fromEntries([
        ['__proto__', 'part-a'],
        ['constructor', 'sort-1'],
      ]),
      updates: { body: 'after' },
      updatedFields: ['body'],
    });
  });

  it('renders read-only keys, rejects omitted attributes and key edits, and submits only explicit SET updates', async () => {
    const user = userEvent.setup();
    vi.mocked(api.queryUserTableItems).mockResolvedValue({
      items: [{ pk: 'doc#1', sk: 'v1', body: 'nvme latency', status: 'draft' }],
      count: 1,
      next_cursor: null,
    });

    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName="docs_rag"
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('doc#1 / v1')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit item' }));

    const dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByRole('heading', { name: 'UpdateItem' })).toBeInTheDocument();

    const pkInput = dialog.getByLabelText('pk');
    const skInput = dialog.getByLabelText('sk');
    expect(pkInput).toHaveAttribute('readonly');
    expect(pkInput).toHaveValue('doc#1');
    expect(skInput).toHaveAttribute('readonly');
    expect(skInput).toHaveValue('v1');

    const editor = dialog.getByRole('textbox', { name: 'Tagged attribute JSON' });
    expect(JSON.parse((editor as HTMLTextAreaElement).value)).toEqual({
      body: 'nvme latency',
      status: 'draft',
    });

    // 1. Submitting without changes is rejected instead of reporting a false save.
    await user.click(dialog.getByRole('button', { name: 'Apply Patch' }));
    expect(dialog.getByRole('alert')).toHaveTextContent(/No attribute changes to save/i);
    expect(editor).toHaveAttribute('aria-invalid', 'true');
    expect(api.updateUserTableItem).not.toHaveBeenCalled();

    // 2. Omitting an existing attribute ("status") is rejected so omission is not mistaken for deletion.
    fireEvent.change(editor, { target: { value: JSON.stringify({ body: 'updated' }) } });
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
    await user.click(dialog.getByRole('button', { name: 'Apply Patch' }));
    expect(dialog.getByRole('alert')).toHaveTextContent(/Cannot remove attributes \(status\)/i);
    expect(dialog.getByRole('alert')).toHaveTextContent(/omitting an attribute will not delete it/i);
    expect(api.updateUserTableItem).not.toHaveBeenCalled();

    // 3. Attempting to change a key attribute in the JSON is rejected.
    fireEvent.change(editor, {
      target: { value: JSON.stringify({ pk: 'doc#2', body: 'updated', status: 'draft' }) },
    });
    await user.click(dialog.getByRole('button', { name: 'Apply Patch' }));
    expect(dialog.getByRole('alert')).toHaveTextContent(/Key attributes \(pk\) are immutable/i);
    expect(api.updateUserTableItem).not.toHaveBeenCalled();

    // 4. Including an unchanged read-only key in the patch JSON is also rejected.
    fireEvent.change(editor, {
      target: { value: JSON.stringify({ pk: 'doc#1', body: 'updated', status: 'draft' }) },
    });
    await user.click(dialog.getByRole('button', { name: 'Apply Patch' }));
    expect(dialog.getByRole('alert')).toHaveTextContent(/Key attributes \(pk\) are read-only/i);
    expect(api.updateUserTableItem).not.toHaveBeenCalled();

    // 5. Keeping unchanged attributes and modifying/adding attributes sends only explicit SET updates.
    fireEvent.change(editor, {
      target: {
        value: JSON.stringify({ body: 'updated', status: 'draft', priority: 2 }),
      },
    });
    await user.click(dialog.getByRole('button', { name: 'Apply Patch' }));
    await waitFor(() => expect(api.updateUserTableItem).toHaveBeenCalledTimes(1));
    expect(api.updateUserTableItem).toHaveBeenCalledWith(
      'docs_rag',
      { pk: 'doc#1', sk: 'v1' },
      { body: 'updated', priority: 2 },
      'csrf-user',
      undefined,
    );
    expect(await screen.findByText('Applied patch (2 updated).')).toBeInTheDocument();
  });

  it('localizes UpdateItem SET patch validation errors in Korean', async () => {
    const user = userEvent.setup();
    vi.mocked(api.queryUserTableItems).mockResolvedValue({
      items: [{ pk: 'doc#1', sk: 'v1', body: 'nvme latency', status: 'draft' }],
      count: 1,
      next_cursor: null,
    });

    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="ko"
        selectedTableName="docs_rag"
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('doc#1 / v1')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '항목 편집' }));

    const dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByRole('heading', { name: 'UpdateItem' })).toBeInTheDocument();
    const editor = dialog.getByRole('textbox', { name: '타입 태그가 있는 속성 JSON' });

    fireEvent.change(editor, { target: { value: JSON.stringify({ body: 'nvme latency' }) } });
    await user.click(dialog.getByRole('button', { name: '패치 적용' }));
    expect(dialog.getByRole('alert')).toHaveTextContent('속성(status)을 생략할 수 없습니다.');
    expect(api.updateUserTableItem).not.toHaveBeenCalled();
  });

  it('preserves distinct escaped string keys with line breaks and submits the exact unchanged key payload', async () => {
    const user = userEvent.setup();
    vi.mocked(api.queryUserTableItems).mockResolvedValue({
      items: [
        { pk: 'doc\n1', sk: 'v\\n1', body: 'with newline' },
        { pk: 'doc1', sk: 'v\n1', body: 'without newline' },
      ],
      count: 2,
      next_cursor: null,
    });

    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName="docs_rag"
        onSelectTableName={vi.fn()}
      />,
    );

    const editButtons = await screen.findAllByRole('button', { name: 'Edit item' });
    expect(editButtons).toHaveLength(2);
    expect(screen.getByText('"doc\\n1" / "v\\\\n1"')).toBeInTheDocument();
    expect(screen.getByText('doc1 / "v\\n1"')).toBeInTheDocument();

    // First item: pk has an actual LF, sk has a literal backslash + 'n'.
    await user.click(editButtons[0]);
    let dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByLabelText('pk')).toHaveValue('"doc\\n1"');
    expect(dialog.getByLabelText('sk')).toHaveValue('"v\\\\n1"');

    const editor = dialog.getByRole('textbox', { name: 'Tagged attribute JSON' });
    fireEvent.change(editor, { target: { value: JSON.stringify({ body: 'patched' }) } });
    await user.click(dialog.getByRole('button', { name: 'Apply Patch' }));
    await waitFor(() => expect(api.updateUserTableItem).toHaveBeenCalledTimes(1));
    expect(api.updateUserTableItem).toHaveBeenCalledWith(
      'docs_rag',
      { pk: 'doc\n1', sk: 'v\\n1' },
      { body: 'patched' },
      'csrf-user',
      undefined,
    );

    // Second item: pk has no LF, sk has an actual LF. Both differ from the first item.
    const refreshedEditButtons = await screen.findAllByRole('button', { name: 'Edit item' });
    await user.click(refreshedEditButtons[1]);
    dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByLabelText('pk')).toHaveValue('doc1');
    expect(dialog.getByLabelText('sk')).toHaveValue('"v\\n1"');
  });
});

describe('User Space 7 menus + SHA-256 upload chunking', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  it('1. BucketsView: Quota/ILM summary, Copy modal, Presigned URL modal, S3 CLI snippet copy', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getCatalog).mockImplementation(async (params) =>
      params?.bucket
        ? {
            prefixes: [],
            objects: [
              {
                key: 'weights.bin',
                size: 1024,
                modified_unix_seconds: 1_700_000_000,
                version: 'v1',
              },
            ],
          }
        : { buckets: ['ml-data'], endpoint: 'https://s3.gamja.local' },
    );
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getBucketQuotaIlmSummary).mockResolvedValue({
      bucket: 'ml-data',
      soft_bytes: 10 * 1024 ** 3,
      hard_bytes: 20 * 1024 ** 3,
      used_bytes: 1024,
      object_count: 1,
      ilm_rules: [{ id: 'r1', prefix: 'tmp/', action: 'expire', after_days: 7, enabled: true }],
    });
    vi.mocked(api.copyUserObject).mockResolvedValue({ ok: true });
    vi.mocked(api.presignUserObject).mockResolvedValue({
      url: 'https://s3.gamja.local/ml-data/weights.bin?X-Amz-Signature=abc',
      method: 'GET',
      expires_secs: 3600,
    });

    wrap(
      <BucketsView
        csrfToken="csrf-user"
        locale="en"
        selectedBucket="ml-data"
        onSelectBucket={vi.fn()}
      />,
    );

    expect(await screen.findByText('weights.bin')).toBeInTheDocument();
    expect(await screen.findByText('1/1 active')).toBeInTheDocument();

    // Copy object modal
    await user.click(screen.getByRole('button', { name: 'Copy weights.bin' }));
    const copyDlg = await screen.findByRole('dialog');
    await user.click(within(copyDlg).getByRole('button', { name: 'Copy' }));
    await waitFor(() =>
      expect(api.copyUserObject).toHaveBeenCalledWith(
        expect.objectContaining({ source_bucket: 'ml-data', source_key: 'weights.bin', dest_key: 'weights.bin.copy' }),
        'csrf-user',
      ),
    );

    // Presigned URL modal
    await user.click(screen.getByRole('button', { name: 'Presign weights.bin' }));
    const presignDlg = await screen.findByRole('dialog');
    await user.click(within(presignDlg).getByRole('button', { name: 'Generate URL' }));
    await waitFor(() =>
      expect(api.presignUserObject).toHaveBeenCalledWith(
        { bucket: 'ml-data', key: 'weights.bin', method: 'GET', expires_secs: 3600 },
        'csrf-user',
      ),
    );
    expect(await within(presignDlg).findByText(/X-Amz-Signature=abc/)).toBeInTheDocument();
  });

  it('2. UserTablesView: Table item CRUD & Hybrid Search', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE], can_create: true });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });
    vi.mocked(api.queryUserTableItems).mockResolvedValue({
      items: [{ pk: 'doc#1', sk: 'v1', body: 'nvme latency' }],
      count: 1,
      next_cursor: null,
    });
    vi.mocked(api.putUserTableItem).mockResolvedValue({ ok: true });
    vi.mocked(api.userHybridSearchTable).mockResolvedValue({
      table: 'docs_rag',
      table_id: 1,
      items: [{ key: { pk: { String: 'doc#1' } }, score: 0.9123, dense_rank: 1 }],
      plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 42, selectivity_bps: 10000 },
    });

    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName="docs_rag"
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('doc#1 / v1')).toBeInTheDocument();

    // Put item
    await user.click(screen.getByRole('button', { name: 'PutItem' }));
    const putDlg = await screen.findByRole('dialog');
    await user.click(within(putDlg).getByRole('button', { name: 'Save Item' }));
    await waitFor(() => expect(api.putUserTableItem).toHaveBeenCalled());

    // Hybrid Search tab
    await user.click(screen.getByRole('tab', { name: 'Vector & Hybrid' }));
    await user.click(screen.getByRole('button', { name: 'Run Search' }));
    await waitFor(() => expect(api.userHybridSearchTable).toHaveBeenCalled());
    expect(await screen.findByText('IvfRaBitQ4')).toBeInTheDocument();
  });

  it('2a. UserTablesView: hides New table action when backend reports can_create=false and preserves inventory', async () => {
    const onTablesLoaded = vi.fn();
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE], can_create: false });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });

    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName={null}
        onSelectTableName={vi.fn()}
        onTablesLoaded={onTablesLoaded}
      />,
    );

    expect(await screen.findByText('docs_rag')).toBeInTheDocument();
    expect(onTablesLoaded).toHaveBeenCalledWith([SAMPLE_TABLE]);
    expect(screen.queryByRole('button', { name: 'New table' })).not.toBeInTheDocument();
  });

  it('2b. UserTablesView: shows New table action when can_create=true and removes it on capability loss', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserTables)
      .mockResolvedValueOnce({ tables: [SAMPLE_TABLE], can_create: true })
      .mockResolvedValueOnce({ tables: [SAMPLE_TABLE], can_create: false });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });

    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName={null}
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('docs_rag')).toBeInTheDocument();
    const newTableBtn = screen.getByRole('button', { name: 'New table' });
    await user.click(newTableBtn);
    expect(await screen.findByText('Create Table')).toBeInTheDocument();

    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByText('Create Table')).not.toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'New table' })).not.toBeInTheDocument(),
    );
    expect(screen.getByText('docs_rag')).toBeInTheDocument();
  });

  it('2c. UserTablesView: fails closed on omitted can_create and initial load failure', async () => {
    vi.mocked(api.getUserTables).mockResolvedValueOnce({ tables: [SAMPLE_TABLE] });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({});

    const { unmount } = wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName={null}
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('docs_rag')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New table' })).not.toBeInTheDocument();
    unmount();

    vi.mocked(api.getUserTables).mockRejectedValueOnce(new api.ApiError(503, 'table gateway down'));
    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName={null}
        onSelectTableName={vi.fn()}
      />,
    );

    await waitFor(() => expect(api.getUserTables).toHaveBeenCalledTimes(2));
    expect(screen.queryByRole('button', { name: 'New table' })).not.toBeInTheDocument();
  });

  it('3. FilesView: mount snippet & file rename', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getShares).mockResolvedValue({
      shares: [{ id: 'team-files', name: 'team-files', host: 'nfs.gamja.local', port: 2049, read_only: false }],
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.listFiles).mockResolvedValue({
      entries: [
        { name: 'report.txt', kind: 'file', size: 256, modified_unix_seconds: 1_700_000_000, mode: 0o644, uid: 1000, gid: 1000, version: 'v1', can_move: true },
      ],
    });
    vi.mocked(api.renameUserFile).mockResolvedValue({ ok: true });

    wrap(
      <FilesView
        csrfToken="csrf-user"
        locale="en"
        selectedShareId="team-files"
        onSelectShareId={vi.fn()}
      />,
    );

    expect(await screen.findByText('report.txt')).toBeInTheDocument();
    expect(screen.getByText(/sudo mount -t nfs/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Rename report.txt' }));
    const dlg = await screen.findByRole('dialog');
    const input = within(dlg).getByRole('textbox');
    await user.clear(input);
    await user.type(input, 'report-v2.txt');
    await user.click(within(dlg).getByRole('button', { name: 'Rename' }));
    await waitFor(() =>
      expect(api.renameUserFile).toHaveBeenCalledWith(
        { share: 'team-files', path: 'report.txt', target: 'report-v2.txt', version: 'v1' },
        'csrf-user',
      ),
    );
  });

  it('4. RegistryView: create repository & docker CLI snippets', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getRegistry)
      .mockResolvedValueOnce({
        configured: true,
        can_create: true,
        endpoint: 'https://reg.gamja.local',
        items: ['ml/inference'],
      })
      .mockResolvedValue({
        configured: true,
        can_create: true,
        endpoint: 'https://reg.gamja.local',
        items: [{ reference: 'v1.0', digest: 'sha256:abc', media_type: 'application/vnd.oci.image.manifest.v1+json', manifest_bytes: 512 }],
      });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.createUserRepository).mockResolvedValue({ ok: true });

    const { rerender } = wrap(
      <RegistryView
        csrfToken="csrf-user"
        locale="en"
        selectedRepo={null}
        onSelectRepo={vi.fn()}
      />,
    );

    expect(await screen.findByText('ml/inference')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'New repository' }));
    const dlg = await screen.findByRole('dialog');
    await user.type(within(dlg).getByPlaceholderText('org/app-service'), 'ml/trainer');
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(api.createUserRepository).toHaveBeenCalledWith('ml/trainer', 'csrf-user'));

    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <RegistryView
            csrfToken="csrf-user"
            locale="en"
            selectedRepo="ml/inference"
            onSelectRepo={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );
    expect(await screen.findByText(/docker pull 'reg\.gamja\.local\/ml\/inference:v1\.0'/)).toBeInTheDocument();
  });

  describe('ManifestDetailView', () => {
    function renderManifest(
      flags: Pick<RegistryManifestDetail, 'manifest_truncated' | 'descriptors_truncated'>,
      count: number,
      locale: Locale = 'en',
    ) {
      const mediaType = 'application/vnd.oci.image.manifest.v1+json';
      wrap(
        <ManifestDetailView
          locale={locale}
          selectedRepo="ml/inference"
          selectedRef="v1.0"
          manifestResource={{
            scope: { isCurrent: () => true, invalidate: vi.fn() },
            status: 'ready',
            data: {
              configured: true,
              items: [],
              manifest: {
                image: { reference: 'v1.0', digest: 'sha256:manifest', media_type: mediaType, manifest_bytes: 512 },
                image_bytes: null,
                platforms: [],
                layers: Array.from({ length: count }, (_, i) => ({
                  digest: `sha256:layer-${i}`,
                  size: 1024,
                  media_type: 'application/vnd.oci.image.layer.v1.tar+gzip',
                })),
                manifest_preview: '{}',
                ...flags,
              },
            },
            error: null,
            updatedAt: 0,
            refreshing: false,
            reload: vi.fn(),
            mutate: vi.fn(),
          }}
          deleteTarget={null}
          onSelectRepo={vi.fn()}
          onBackToRepo={vi.fn()}
          onSetDeleteTarget={vi.fn()}
          onDeleteImage={vi.fn()}
        />,
      );
    }

    it('labels the full returned descriptor slice, including its last page, as partial', async () => {
      const user = userEvent.setup();
      renderManifest({ manifest_truncated: false, descriptors_truncated: true }, 128);

      expect(screen.getByRole('status')).toHaveTextContent(
        'Partial result: the server returned only part of the manifest or descriptor list.',
      );
      expect(screen.getByRole('heading', { name: 'Returned layers (128)' })).toBeInTheDocument();
      expect(screen.queryByRole('heading', { name: 'Layers (128)' })).not.toBeInTheDocument();

      const pagination = within(screen.getByRole('navigation', { name: 'Layers pagination' }));
      expect(pagination.getByText('1-10 / 128')).toBeInTheDocument();
      await user.click(pagination.getByRole('button', { name: 'Last page' }));
      expect(pagination.getByText('121-128 / 128')).toBeInTheDocument();
      expect(screen.getByText('sha256:layer-127')).toBeInTheDocument();
      expect(within(screen.getByRole('table')).getAllByRole('row')).toHaveLength(9);
      expect(pagination.getByRole('button', { name: 'Next page' })).toBeDisabled();
      expect(screen.getByRole('heading', { name: 'Returned layers (128)' })).toBeInTheDocument();
      expect(screen.getByRole('status')).toBeInTheDocument();
    });

    it.each([
      { manifestTruncated: true, descriptorsTruncated: false },
      { manifestTruncated: true, descriptorsTruncated: true },
      { manifestTruncated: true, descriptorsTruncated: undefined },
      { manifestTruncated: false, descriptorsTruncated: true },
    ])(
      'labels zero returned layers as partial (manifest=$manifestTruncated, descriptors=$descriptorsTruncated)',
      ({ manifestTruncated, descriptorsTruncated }) => {
        renderManifest({ manifest_truncated: manifestTruncated, descriptors_truncated: descriptorsTruncated }, 0);

        expect(screen.getByRole('status')).toHaveTextContent('Partial result:');
        expect(screen.getByRole('heading', { name: 'Returned layers (0)' })).toBeInTheDocument();
        expect(screen.getByText('No layers returned.')).toBeInTheDocument();
        expect(screen.queryByRole('navigation', { name: 'Layers pagination' })).not.toBeInTheDocument();
      },
    );

    it.each([
      { count: 128, descriptorsTruncated: false },
      { count: 0, descriptorsTruncated: false },
      { count: 3, descriptorsTruncated: undefined },
    ])('shows the exact count for a complete manifest with $count layers', ({ count, descriptorsTruncated }) => {
      renderManifest({ manifest_truncated: false, descriptors_truncated: descriptorsTruncated }, count);

      expect(screen.getByRole('heading', { name: `Layers (${count})` })).toBeInTheDocument();
      expect(screen.queryByRole('heading', { name: `Returned layers (${count})` })).not.toBeInTheDocument();
      expect(screen.queryByRole('status')).not.toBeInTheDocument();
      if (count === 0) expect(screen.getByText('No layers listed.')).toBeInTheDocument();
    });

    it('localizes both the partial notice and returned layer count in Korean', () => {
      renderManifest({ manifest_truncated: true, descriptors_truncated: false }, 0, 'ko');

      expect(screen.getByRole('status')).toHaveTextContent(
        '부분 결과: 서버가 매니페스트 또는 디스크립터 목록의 일부만 반환했습니다.',
      );
      expect(screen.getByRole('heading', { name: '반환된 레이어(0)' })).toBeInTheDocument();
      expect(screen.getByText('반환된 레이어가 없습니다.')).toBeInTheDocument();
    });
  });

  it('5. UserVolumesView: COW snapshot create/restore & K8s YAML copy', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    vi.mocked(api.getUserVolumes).mockResolvedValue({
      volumes: [
        { id: 'vol-a', pvc_name: 'pg-data', namespace: 'prod', capacity_bytes: 50 * 1024 ** 3, tier: 'hot', mount_state: 'mounted', attached_node: 'node-1' },
      ],
    });
    vi.mocked(api.getUserVolumeSnapshots).mockResolvedValue({
      snapshots: [{ snap_id: 'snap-001', volume_id: 'vol-a', name: 'daily', size_bytes: 10 * 1024 ** 3, created_at_ms: 1_700_000_000_000 }],
    });
    vi.mocked(api.createUserVolumeSnapshot).mockResolvedValue({ snap_id: 'snap-002', volume_id: 'vol-a', name: 'pre-mig' });

    wrap(
      <UserVolumesView
        csrfToken="csrf-user"
        locale="en"
        selectedVolumeId="vol-a"
        onSelectVolumeId={vi.fn()}
      />,
    );

    expect(await screen.findByText('snap-001')).toBeInTheDocument();
    expect(screen.getByText(/provisioner: block\.csi\.gamja\.io/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Create COW Snapshot' }));
    const dlg = await screen.findByRole('dialog');
    await user.click(within(dlg).getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(api.createUserVolumeSnapshot).toHaveBeenCalledWith('vol-a', expect.any(String), 'csrf-user'));

    const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyButtons[0]);
    expect(writeTextSpy).toHaveBeenCalledWith(expect.stringContaining('kind: StorageClass'));
  });

  it.each(['empty', 'error', 'resolved'] as const)(
    'UserVolumesView withholds manifests while a selected volume is unresolved (%s inventory)',
    async (outcome) => {
      let settleInventory!: () => void;
      vi.mocked(api.getUserVolumes).mockImplementationOnce(
        () => new Promise((resolve, reject) => {
          settleInventory = () => {
            if (outcome === 'error') {
              reject(new Error('inventory unavailable'));
            } else {
              resolve({
                volumes: outcome === 'empty' ? [] : [{
                  id: 'vol-pending',
                  pvc_name: 'reported-pvc',
                  namespace: 'prod',
                  capacity_bytes: 8 * 1024 ** 5,
                  tier: 'hot',
                  storage_class: 'reported-class',
                  mount_state: 'mounted',
                }],
              });
            }
          };
        }),
      );
      vi.mocked(api.getUserVolumeSnapshots).mockResolvedValue({ snapshots: [] });

      wrap(
        <UserVolumesView
          csrfToken="csrf-user"
          locale="en"
          selectedVolumeId="vol-pending"
          onSelectVolumeId={vi.fn()}
        />,
      );

      expect(screen.getAllByRole('status', { name: 'Loading' }).length).toBeGreaterThan(0);
      expect(screen.queryByText('Kubernetes StorageClass YAML')).not.toBeInTheDocument();
      expect(screen.queryByText('Kubernetes PVC YAML')).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Copy' })).not.toBeInTheDocument();

      await act(async () => settleInventory());

      if (outcome === 'resolved') {
        expect(await screen.findByText(/name: reported-pvc/)).toHaveTextContent('storage: 8Pi');
        expect(screen.getAllByRole('button', { name: 'Copy' })).toHaveLength(2);
      } else {
        if (outcome === 'empty') {
          expect(await screen.findByText('Selected volume was not found.')).toBeInTheDocument();
        } else {
          expect(await screen.findByRole('alert')).toHaveTextContent('Could not load');
          expect(screen.queryByText('Selected volume was not found.')).not.toBeInTheDocument();
        }
        expect(screen.queryByText('Kubernetes StorageClass YAML')).not.toBeInTheDocument();
        expect(screen.queryByText('Kubernetes PVC YAML')).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Copy' })).not.toBeInTheDocument();
      }
    },
  );

  it('6. UserWebhooksView: create webhook & DLQ replay', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserWebhooks).mockResolvedValue({ hooks: [] });
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({
      entries: [{ entry_id: 'udlq-1', hook_id: 'my-hook', attempts: 2, last_error: 'timeout', event: { type: 'object.created' } }],
    });
    vi.mocked(api.upsertUserWebhook).mockResolvedValue({
      id: 'my-hook',
      name: 'My Hook',
      preset: 'webhook',
      url: 'https://hooks.example.com/events',
      enabled: true,
      dedup_window_secs: 30,
      filter: { event_types: ['object.created'], min_severity: 'info', subjects: [] },
    });
    vi.mocked(api.replayUserWebhookDlq).mockResolvedValue({ ok: true });

    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
    const sheet = await screen.findByRole('dialog');
    await user.type(within(sheet).getByPlaceholderText('rag-ingest-hook'), 'my-hook');
    await user.type(within(sheet).getByPlaceholderText('RAG Pipeline Trigger'), 'My Hook');
    await user.type(within(sheet).getByPlaceholderText('https://hooks.example.com/events'), 'https://hooks.example.com/events');
    await user.click(within(sheet).getByRole('button', { name: 'Save Webhook' }));
    await waitFor(() => expect(api.upsertUserWebhook).toHaveBeenCalled());

    await user.click(screen.getByRole('tab', { name: 'DLQ' }));
    await user.click(await screen.findByRole('button', { name: 'Replay' }));
    await waitFor(() => expect(api.replayUserWebhookDlq).toHaveBeenCalledWith('udlq-1', 'csrf-user'));
  });

  it('7. CredentialsView: STS credential issuance & endpoint copy', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({
      s3: 'https://s3.gamja.local',
      table: 'https://table.gamja.local',
      registry: 'https://reg.gamja.local',
      webdav: 'https://dav.gamja.local',
      nfs: 'nfs://nfs.gamja.local:2049',
    });
    vi.mocked(api.issueUserStsCredentials).mockResolvedValue({
      access_key_id: 'GJAS1234',
      secret_access_key: 'sec-xyz',
      session_token: 'tok-abc',
      expiration: 1_900_000_000,
      scope: 'all',
    });

    wrap(<CredentialsView session={USER_SESSION} locale="en" />);

    expect(await screen.findByText('https://s3.gamja.local')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Issue STS credentials' }));
    await waitFor(() =>
      expect(api.issueUserStsCredentials).toHaveBeenCalledWith(
        { scope: 'all', duration_secs: 3600 },
        'csrf-user-token',
      ),
    );
    expect(await screen.findByText(/GJAS1234/)).toBeInTheDocument();

    const copyBtns = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyBtns[0]);
    expect(writeTextSpy).toHaveBeenCalledWith('https://s3.gamja.local');
  });

  it('8. lib/upload.ts: computes SHA-256 chunk hashes & drives resumableUpload', async () => {
    const payload = new Uint8Array(1_200_000);
    payload.fill(65);
    const file = new File([payload], 'weights.bin', { type: 'application/octet-stream', lastModified: 1700000000 });

    const digest = await hashRange(file, 0, file.size);
    expect(digest).toHaveLength(32);

    const fp = await computeSourceFingerprint(file);
    expect(fp.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(fp.size).toBe(1_200_000);

    vi.mocked(api.uploadCommand)
      .mockResolvedValueOnce({
        session: {
          id: 'up-1',
          path: 'weights.bin',
          status: 'open',
          part_bytes: 1024 * 1024,
          expires_at: 1_900_000_000,
          source: fp,
        },
        parts: [],
        next_part: null,
      })
      .mockResolvedValueOnce({
        session: {
          id: 'up-1',
          path: 'weights.bin',
          status: 'open',
          part_bytes: 1024 * 1024,
          expires_at: 1_900_000_000,
          source: fp,
        },
        parts: [],
        next_part: null,
      })
      .mockResolvedValueOnce({
        session: {
          id: 'up-1',
          path: 'weights.bin',
          status: 'completing',
          part_bytes: 1024 * 1024,
          expires_at: null,
          source: fp,
        },
        parts: [],
        next_part: null,
      })
      .mockResolvedValueOnce({
        session: {
          id: 'up-1',
          path: 'weights.bin',
          status: 'done',
          part_bytes: 1024 * 1024,
          expires_at: 1_900_000_500,
          source: fp,
        },
        parts: [],
        next_part: null,
      });
    vi.mocked(api.sendUploadPart).mockResolvedValue({ ok: true });

    const doneSess = await resumableUpload(
      { csrf: 'csrf-user', kind: 'objects', share: 'ml-data', path: 'weights.bin' },
      file,
    );
    expect(doneSess.id).toBe('up-1');
    expect(doneSess.status).toBe('done');
    expect(doneSess.expires_at).toBe(1_900_000_500);
    expect(api.sendUploadPart).toHaveBeenCalledTimes(2);
    expect(api.uploadCommand).toHaveBeenCalledWith(
      expect.anything(),
      'complete',
      expect.objectContaining({ id: 'up-1', sha256: expect.any(String) }),
      expect.anything(),
    );
  });

  it('8b. lib/upload.ts: resuming a completing upload with empty parts monitors publication without retransferring parts', async () => {
    const file = new File([new Uint8Array(64).fill(7)], 'model.bin', {
      type: 'application/octet-stream',
      lastModified: 1700000000,
    });
    const fp = await computeSourceFingerprint(file);
    const staleOpenSession = {
      id: 'up-pub',
      path: 'model.bin',
      status: 'open' as const,
      part_bytes: 1024 * 1024,
      expires_at: 1_900_000_000,
      source: fp,
    };

    vi.useFakeTimers();
    try {
      vi.mocked(api.uploadCommand)
        .mockResolvedValueOnce({
          session: { ...staleOpenSession, status: 'completing', expires_at: null },
          parts: [],
          next_part: null,
        })
        .mockResolvedValueOnce({
          session: { ...staleOpenSession, status: 'done', expires_at: 1_900_000_999 },
          parts: [],
          next_part: null,
        });

      const progress: Array<[number, string]> = [];
      const promise = resumableUpload(
        { csrf: 'csrf-user', kind: 'objects', share: 'ml-data', path: 'model.bin' },
        file,
        {
          session: staleOpenSession,
          pollIntervalMs: 1_000,
          completionTimeoutMs: 5_000,
          onProgress: (ratio, text) => progress.push([ratio, text]),
        },
      );

      await vi.advanceTimersByTimeAsync(1_000);
      const terminal = await promise;

      expect(terminal.status).toBe('done');
      expect(terminal.expires_at).toBe(1_900_000_999);
      expect(api.sendUploadPart).not.toHaveBeenCalled();
      expect(
        vi.mocked(api.uploadCommand).mock.calls.every(([, op]) => op === 'status'),
      ).toBe(true);
      expect(progress).toContainEqual([1, 'Verifying and publishing']);
      expect(progress[progress.length - 1]).toEqual([1, 'Upload complete']);
    } finally {
      vi.useRealTimers();
    }
  });

  it('8c. lib/upload.ts: exhaustively handles done, failed, aborting, and unexpected open transitions without part writes', async () => {
    const file = new File([new Uint8Array(32).fill(9)], 'checkpoint.bin', {
      type: 'application/octet-stream',
      lastModified: 1700000001,
    });
    const fp = await computeSourceFingerprint(file);
    const ctx = { csrf: 'csrf-user', kind: 'objects' as const, share: 'ml-data', path: 'checkpoint.bin' };
    const baseSession = {
      id: 'up-state',
      path: 'checkpoint.bin',
      status: 'open' as const,
      part_bytes: 1024 * 1024,
      expires_at: 1_900_000_000,
      source: fp,
    };

    // Initial status already done -> returns authoritative terminal session, zero part writes
    vi.mocked(api.uploadCommand).mockResolvedValueOnce({
      session: { ...baseSession, status: 'done', expires_at: 1_900_001_111 },
      parts: [],
      next_part: null,
    });
    const alreadyDone = await resumableUpload(ctx, file, { session: baseSession });
    expect(alreadyDone.status).toBe('done');
    expect(alreadyDone.expires_at).toBe(1_900_001_111);
    expect(api.sendUploadPart).not.toHaveBeenCalled();

    // Initial status failed -> throws typed UploadSessionError('failed')
    vi.mocked(api.uploadCommand).mockResolvedValueOnce({
      session: { ...baseSession, status: 'failed', expires_at: null },
      parts: [],
      next_part: null,
    });
    await expect(resumableUpload(ctx, file, { session: baseSession })).rejects.toMatchObject({
      name: 'UploadSessionError',
      code: 'failed',
      session: expect.objectContaining({ status: 'failed', expires_at: null }),
    });
    expect(api.sendUploadPart).not.toHaveBeenCalled();

    // Initial status aborting -> throws typed UploadSessionError('aborting')
    vi.mocked(api.uploadCommand).mockResolvedValueOnce({
      session: { ...baseSession, status: 'aborting', expires_at: 1_900_000_222 },
      parts: [],
      next_part: null,
    });
    await expect(resumableUpload(ctx, file, { session: baseSession })).rejects.toMatchObject({
      name: 'UploadSessionError',
      code: 'aborting',
      session: expect.objectContaining({ status: 'aborting' }),
    });
    expect(api.sendUploadPart).not.toHaveBeenCalled();

    // Completing -> aborting / unexpected_open during publication monitoring
    vi.useFakeTimers();
    try {
      vi.mocked(api.uploadCommand)
        .mockResolvedValueOnce({
          session: { ...baseSession, status: 'completing', expires_at: null },
          parts: [],
          next_part: null,
        })
        .mockResolvedValueOnce({
          session: { ...baseSession, status: 'open', expires_at: 1_900_000_333 },
          parts: [],
          next_part: null,
        });

      const monitorPromise = resumableUpload(ctx, file, {
        session: baseSession,
        pollIntervalMs: 500,
        completionTimeoutMs: 2_000,
      });
      const caught = monitorPromise.catch((e) => e);
      await vi.advanceTimersByTimeAsync(500);
      const err = await caught;
      expect(err).toBeInstanceOf(UploadSessionError);
      expect((err as UploadSessionError).code).toBe('unexpected_open');
      expect(api.sendUploadPart).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('8d. lib/upload.ts: bounds extended completing polling and cancels promptly via AbortSignal', async () => {
    const file = new File([new Uint8Array(16).fill(3)], 'slow.bin', {
      type: 'application/octet-stream',
      lastModified: 1700000002,
    });
    const fp = await computeSourceFingerprint(file);
    const ctx = { csrf: 'csrf-user', kind: 'objects' as const, share: 'ml-data', path: 'slow.bin' };
    const baseSession = {
      id: 'up-slow',
      path: 'slow.bin',
      status: 'completing' as const,
      part_bytes: 1024 * 1024,
      expires_at: null,
      source: fp,
    };

    vi.useFakeTimers();
    try {
      vi.mocked(api.uploadCommand).mockResolvedValue({
        session: baseSession,
        parts: [],
        next_part: null,
      });

      const pendingPromise = resumableUpload(ctx, file, {
        session: baseSession,
        pollIntervalMs: 1_000,
        completionTimeoutMs: 2_500,
      });
      const pendingError = pendingPromise.catch((e) => e);
      await vi.advanceTimersByTimeAsync(3_000);
      const err = await pendingError;
      expect(err).toBeInstanceOf(UploadPublicationPendingError);
      expect((err as UploadPublicationPendingError).session.status).toBe('completing');
      expect(api.sendUploadPart).not.toHaveBeenCalled();

      // Cancellation during poll sleep rejects immediately with AbortError
      const controller = new AbortController();
      const canceledPromise = resumableUpload(ctx, file, {
        session: baseSession,
        signal: controller.signal,
        pollIntervalMs: 10_000,
        completionTimeoutMs: 60_000,
      });
      const canceledError = canceledPromise.catch((e) => e);
      await vi.advanceTimersByTimeAsync(50);
      controller.abort();
      const abortErr = await canceledError;
      expect(abortErr).toBeInstanceOf(DOMException);
      expect((abortErr as DOMException).name).toBe('AbortError');
    } finally {
      vi.useRealTimers();
    }
  });

  it('8e. PendingUploadsCard: renders phase-specific status and actions for all five upload statuses', () => {
    const source = {
      name: 'weights.bin',
      size: 2048,
      modified: 1700000000,
      fingerprint: 'a'.repeat(64),
      content_type: 'application/octet-stream',
    };
    const sessions = (['open', 'completing', 'done', 'failed', 'aborting'] as const).map(
      (status) => ({
        id: `up-${status}`,
        path: `${status}.bin`,
        status,
        part_bytes: 1024 * 1024,
        expires_at: status === 'completing' || status === 'failed' ? null : 1_900_000_000,
        source,
      }),
    );
    const reload = vi.fn().mockResolvedValue(undefined);
    const onRefresh = vi.fn().mockResolvedValue(undefined);

    wrap(
      <PendingUploadsCard
        resource={{
          scope: { isCurrent: () => true, invalidate: vi.fn().mockResolvedValue(undefined) },
          status: 'ready',
          data: { sessions, next_cursor: null },
          refreshing: false,
          error: null,
          updatedAt: Date.now(),
          reload,
          restart: vi.fn(),
          mutate: vi.fn(),
          navigation: {
            page: 1,
            hasNext: false,
            hasPrevious: false,
            canAdvance: false,
            next: vi.fn(),
            previous: vi.fn(),
            first: vi.fn(),
          },
        }}
        locale="en"
        uploadBusy={false}
        onRefresh={onRefresh}
        onUploadFile={vi.fn().mockResolvedValue(undefined)}
        onDiscardUpload={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    for (const status of ['open', 'completing', 'done', 'failed', 'aborting'] as const) {
      const phase = describeUploadSessionPhase(status);
      const row = screen.getByText(`${status}.bin`).closest('tr')!;
      expect(within(row).getByText(phase.label)).toBeInTheDocument();
      expect(Boolean(within(row).queryByRole('button', { name: `Resume upload ${status}.bin` }))).toBe(
        phase.canResume,
      );
      expect(Boolean(within(row).queryByRole('button', { name: `Discard upload ${status}.bin` }))).toBe(
        phase.canDiscard,
      );
      expect(Boolean(within(row).queryByRole('button', { name: `Refresh ${status}.bin` }))).toBe(
        phase.canRefresh,
      );
    }

    fireEvent.click(screen.getByRole('button', { name: 'Refresh completing.bin' }));
    expect(onRefresh).toHaveBeenCalledTimes(1);
    expect(reload).not.toHaveBeenCalled();
  });

  it('8f. lib/upload.ts: enforces exact monitoring deadline without post-sleep overrun and classifies status RequestTimeoutError as pending', async () => {
    const ctx = { csrf: 'csrf-user', kind: 'objects' as const, share: 'ml-data', path: 'slow.bin' };
    const source = {
      name: 'slow.bin',
      size: 16,
      modified: 1700000002,
      fingerprint: 'b'.repeat(64),
      content_type: 'application/octet-stream',
    };
    const initialSession = {
      id: 'up-boundary',
      path: 'slow.bin',
      status: 'open' as const,
      part_bytes: 1024 * 1024,
      expires_at: 1_900_000_000,
      source,
    };
    const authoritativeCompleting = {
      ...initialSession,
      status: 'completing' as const,
      expires_at: null,
    };

    vi.useFakeTimers();
    try {
      // 1) When poll sleep consumes the entire remaining budget, stop at the deadline
      // without issuing another status request with a fresh 12s timeout.
      vi.mocked(api.uploadCommand).mockReset();
      const observedTimeouts: number[] = [];
      vi.mocked(api.uploadCommand).mockImplementation(async (_ctx, _op, _body, options) => {
        observedTimeouts.push(options?.timeoutMs ?? -1);
        return { session: authoritativeCompleting, parts: [], next_part: null };
      });

      const postSleepPromise = monitorUploadPublication(ctx, authoritativeCompleting, {
        pollIntervalMs: 1_000,
        completionTimeoutMs: 2_500,
        waitBeforeFirstPoll: true,
      });
      const postSleepError = postSleepPromise.catch((e) => e);
      await vi.advanceTimersByTimeAsync(2_500);
      const err1 = await postSleepError;
      expect(err1).toBeInstanceOf(UploadPublicationPendingError);
      expect((err1 as UploadPublicationPendingError).session).toEqual(authoritativeCompleting);
      // Only polls at t=1000 (1500ms left) and t=2000 (500ms left); no poll at t=2500.
      expect(observedTimeouts).toEqual([1_500, 500]);

      // 2) A delayed status request at the remaining-budget boundary receives only the
      // remaining budget as timeoutMs and converts RequestTimeoutError into pending,
      // retaining the last authoritative session.
      vi.mocked(api.uploadCommand).mockReset();
      const boundaryTimeouts: number[] = [];
      let callIndex = 0;
      vi.mocked(api.uploadCommand).mockImplementation((_ctx, _op, _body, options) => {
        callIndex += 1;
        const timeoutMs = options?.timeoutMs ?? 12_000;
        boundaryTimeouts.push(timeoutMs);
        if (callIndex === 1) {
          return new Promise((resolve) => {
            setTimeout(
              () => resolve({ session: authoritativeCompleting, parts: [], next_part: null }),
              1_000,
            );
          });
        }
        return new Promise((_resolve, reject) => {
          setTimeout(() => reject(new api.RequestTimeoutError(timeoutMs)), timeoutMs);
        });
      });

      const timeoutPromise = monitorUploadPublication(ctx, initialSession, {
        pollIntervalMs: 1_000,
        completionTimeoutMs: 2_500,
        waitBeforeFirstPoll: false,
      });
      const timeoutError = timeoutPromise.catch((e) => e);
      // t=0..1000 first status resolves; t=1000..2000 sleep; t=2000..2500 second status times out.
      await vi.advanceTimersByTimeAsync(2_500);
      const err2 = await timeoutError;
      expect(err2).toBeInstanceOf(UploadPublicationPendingError);
      expect((err2 as UploadPublicationPendingError).session).toEqual(authoritativeCompleting);
      expect(boundaryTimeouts).toEqual([2_500, 500]);

      // 3) Explicit caller cancellation during an in-flight status request stays AbortError.
      vi.mocked(api.uploadCommand).mockReset();
      const controller = new AbortController();
      vi.mocked(api.uploadCommand).mockImplementation(
        (_ctx, _op, _body, options) =>
          new Promise((_resolve, reject) => {
            options?.signal?.addEventListener(
              'abort',
              () => reject(options.signal?.reason ?? new DOMException('Aborted', 'AbortError')),
              { once: true },
            );
          }),
      );

      const cancelPromise = monitorUploadPublication(ctx, authoritativeCompleting, {
        signal: controller.signal,
        pollIntervalMs: 1_000,
        completionTimeoutMs: 5_000,
        waitBeforeFirstPoll: false,
      });
      const cancelError = cancelPromise.catch((e) => e);
      await vi.advanceTimersByTimeAsync(100);
      controller.abort();
      const err3 = await cancelError;
      expect(err3).toBeInstanceOf(DOMException);
      expect((err3 as DOMException).name).toBe('AbortError');
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('FilesView directory identity', () => {
  function deferred<T>() {
    let resolve!: (value: T) => void;
    let reject!: (reason: unknown) => void;
    const promise = new Promise<T>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  }

  function listing(name: string, version = 'v1'): FileListResponse {
    return {
      entries: [
        {
          name,
          kind: 'file',
          size: 256,
          modified_unix_seconds: 1700000000,
          mode: 0o644,
          uid: 1000,
          gid: 1000,
          version,
          can_move: true,
          can_delete: true,
        },
      ],
      can_upload: true,
      can_mkdir: true,
    };
  }

  function renderDirectory() {
    const onSelectShareId = vi.fn();
    const view = (selectedShareId: string | null) => (
      <FilesView
        csrfToken="csrf-user"
        locale="en"
        selectedShareId={selectedShareId}
        onSelectShareId={onSelectShareId}
      />
    );
    const result = wrap(view('team-files'));
    return {
      ...result,
      selectShare: (id: string | null) =>
        result.rerender(
          <TooltipProvider>
            <NotificationProvider>{view(id)}</NotificationProvider>
          </TooltipProvider>,
        ),
    };
  }

  function navigate(path: string) {
    const input = screen.getByLabelText('Directory path');
    fireEvent.change(input, { target: { value: path } });
    fireEvent.submit(input.closest('form')!);
  }

  function expectNoRow(name: string) {
    expect(screen.queryByText(name)).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: `Download ${name}` })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: `Rename ${name}` })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: `Delete ${name}` })).not.toBeInTheDocument();
  }

  function expectDirectory(share: string, path: string, name: string, version: string) {
    expect(screen.getByRole('button', { name: share })).toBeInTheDocument();
    if (path) expect(screen.getByRole('button', { name: path })).toBeInTheDocument();
    expect(screen.getByLabelText('Directory path')).toHaveValue(path);
    const link = screen.getByRole('link', { name: `Download ${name}` });
    const params = new URL(link.getAttribute('href')!, window.location.href).searchParams;
    expect(Object.fromEntries(params)).toEqual({
      share,
      path: path ? `${path}/${name}` : name,
      version,
    });
  }

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.listFiles).mockReset();
    vi.mocked(api.renameUserFile).mockReset();
    vi.mocked(api.mkdir).mockReset();
    vi.mocked(api.storageCommand).mockReset();
    vi.mocked(api.uploadFile).mockReset();
    vi.mocked(api.getShares).mockResolvedValue({
      shares: ['team-files', 'other-files'].map((id) => ({
        id,
        name: id,
        host: 'nfs.gamja.local',
        port: 2049,
        read_only: false,
      })),
    });
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
  });

  it('loads directory pages and capabilities through the strict server listing wire contract', async () => {
    const { listFiles } = await vi.importActual<typeof api>('@/lib/api');
    vi.mocked(api.listFiles).mockImplementation(listFiles);
    const cursor = 'directory/opaque+==';
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (path, init) => {
      expect(path).toBe('/console/api/user/files/list');
      return storageListWireResponse(init, (after) => ({
        ...listing(after === null ? 'first.txt' : 'second.txt'),
        next_cursor: after === null ? cursor : null,
      }));
    });

    try {
      const { unmount } = renderDirectory();
      expect(await screen.findByText('first.txt')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled();
      expect(screen.getByRole('button', { name: 'New folder' })).toBeEnabled();
      const pagination = screen.getByRole('navigation', { name: 'Files pagination' });
      fireEvent.click(within(pagination).getByRole('button', { name: 'Next page' }));
      expect(await screen.findByText('second.txt')).toBeInTheDocument();
      expect(screen.queryByText('first.txt')).not.toBeInTheDocument();
      expect(within(pagination).getByRole('button', { name: 'Next page' })).toBeDisabled();
      expect(fetchMock.mock.calls.map(([, init]) => JSON.parse(String(init?.body)))).toEqual([
        { share: 'team-files', path: '', after: null, limit: 20 },
        { share: 'team-files', path: '', after: cursor, limit: 20 },
      ]);
      unmount();
    } finally {
      fetchMock.mockRestore();
      vi.mocked(api.listFiles).mockReset();
    }
  });

  it('clears rows and permissions immediately and ignores out-of-order directory responses', async () => {
    const alpha = deferred<FileListResponse>();
    const beta = deferred<FileListResponse>();
    const staleRefresh = deferred<FileListResponse>();
    const refresh = deferred<FileListResponse>();
    vi.mocked(api.listFiles)
      .mockResolvedValueOnce(listing('root.txt'))
      .mockReturnValueOnce(alpha.promise)
      .mockReturnValueOnce(beta.promise)
      .mockReturnValueOnce(staleRefresh.promise)
      .mockReturnValueOnce(refresh.promise);
    const { container } = renderDirectory();

    await screen.findByText('root.txt');
    expectDirectory('team-files', '', 'root.txt', 'v1');
    const rootPicker = container.querySelector('input[type="file"]');
    expect(rootPicker).toBeInTheDocument();

    navigate('/alpha/');
    expect(screen.getByRole('button', { name: 'alpha' })).toBeInTheDocument();
    expect(screen.getByLabelText('Directory path')).toHaveValue('alpha');
    expectNoRow('root.txt');
    expect(rootPicker).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Upload' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New folder' })).not.toBeInTheDocument();

    navigate('beta');
    expect(screen.getByRole('button', { name: 'beta' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'alpha' })).not.toBeInTheDocument();
    expectNoRow('root.txt');
    await act(async () => beta.resolve(listing('beta.txt', 'v-beta')));
    expectDirectory('team-files', 'beta', 'beta.txt', 'v-beta');
    expect(screen.getByRole('button', { name: 'Rename beta.txt' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Delete beta.txt' })).toBeEnabled();

    await act(async () => alpha.resolve(listing('alpha.txt')));
    expectNoRow('alpha.txt');
    expectDirectory('team-files', 'beta', 'beta.txt', 'v-beta');

    // Normalizing an unchanged path is a refresh, not a new selection.
    const betaPicker = container.querySelector('input[type="file"]');
    navigate('/beta/');
    expect(api.listFiles).toHaveBeenCalledTimes(4);
    expect(api.listFiles).toHaveBeenLastCalledWith(
      { share: 'team-files', path: 'beta', after: null },
      { csrf: 'csrf-user', signal: expect.any(AbortSignal) },
    );
    expectDirectory('team-files', 'beta', 'beta.txt', 'v-beta');
    expect(betaPicker).toBeInTheDocument();
    navigate('beta');
    expect(api.listFiles).toHaveBeenCalledTimes(5);
    await act(async () => refresh.resolve(listing('beta.txt', 'v-refreshed')));
    await act(async () => staleRefresh.resolve(listing('beta.txt', 'v-stale')));
    expectDirectory('team-files', 'beta', 'beta.txt', 'v-refreshed');
  });

  it('resets nested path, open dialog and picker across share changes and deselection', async () => {
    const other = deferred<FileListResponse>();
    const root = deferred<FileListResponse>();
    vi.mocked(api.listFiles)
      .mockResolvedValueOnce(listing('root.txt'))
      .mockResolvedValueOnce(listing('same.txt', 'v-team'))
      .mockReturnValueOnce(other.promise)
      .mockReturnValueOnce(root.promise);
    const { container, selectShare } = renderDirectory();
    await screen.findByText('root.txt');
    navigate('nested');
    await screen.findByText('same.txt');
    expectDirectory('team-files', 'nested', 'same.txt', 'v-team');
    const teamPicker = container.querySelector('input[type="file"]')!;
    fireEvent.click(screen.getByRole('button', { name: 'Rename same.txt' }));
    expect(screen.getByRole('dialog')).toBeInTheDocument();

    selectShare('other-files');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Directory path')).toHaveValue('');
    expect(screen.queryByRole('button', { name: 'nested' })).not.toBeInTheDocument();
    expectNoRow('same.txt');
    expect(teamPicker).not.toBeInTheDocument();
    expect(api.listFiles).toHaveBeenLastCalledWith(
      { share: 'other-files', path: '', after: null },
      { csrf: 'csrf-user', signal: expect.any(AbortSignal) },
    );

    const readOnly = listing('same.txt', 'v-other');
    readOnly.entries[0] = { ...readOnly.entries[0], can_move: false, can_delete: false };
    await act(async () =>
      other.resolve({ ...readOnly, read_only: true, can_upload: false, can_mkdir: false }),
    );
    expectDirectory('other-files', '', 'same.txt', 'v-other');
    expect(screen.queryByRole('button', { name: 'Rename same.txt' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete same.txt' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Upload' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New folder' })).not.toBeInTheDocument();

    selectShare(null);
    expectNoRow('same.txt');
    selectShare('team-files');
    expect(screen.getByLabelText('Directory path')).toHaveValue('');
    expectNoRow('same.txt');
    await act(async () => root.resolve(listing('new-root.txt')));
    expectDirectory('team-files', '', 'new-root.txt', 'v1');
    expect(container.querySelector('input[type="file"]')).not.toBe(teamPicker);
    expect(api.renameUserFile).not.toHaveBeenCalled();
  });

  it('keeps the active access-denied result and ignores a late failure from the previous share', async () => {
    const stale = deferred<FileListResponse>();
    vi.mocked(api.listFiles)
      .mockResolvedValueOnce(listing('root.txt'))
      .mockReturnValueOnce(stale.promise)
      .mockRejectedValueOnce(new api.ApiError(403))
      .mockResolvedValueOnce(listing('restored.txt'));
    const { selectShare } = renderDirectory();
    await screen.findByText('root.txt');
    navigate('nested');
    expectNoRow('root.txt');

    selectShare('other-files');
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 403');
    expect(screen.getByLabelText('Directory path')).toHaveValue('');
    expectNoRow('root.txt');
    expect(screen.queryByRole('button', { name: 'Upload' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New folder' })).not.toBeInTheDocument();

    await act(async () => stale.reject(new api.ApiError(500)));
    expect(screen.getByRole('alert')).toHaveTextContent('HTTP 403');
    expect(screen.getByRole('alert')).not.toHaveTextContent('HTTP 500');
    selectShare('team-files');
    await screen.findByText('restored.txt');
    expectDirectory('team-files', '', 'restored.txt', 'v1');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('ignores an old picker and delayed upload even after returning to the same directory', async () => {
    const oldUpload = deferred<unknown>();
    const newUpload = deferred<unknown>();
    const revisit = deferred<FileListResponse>();
    const refreshed = deferred<FileListResponse>();
    vi.mocked(api.listFiles)
      .mockResolvedValueOnce(listing('first-root.txt'))
      .mockResolvedValueOnce(listing('nested.txt'))
      .mockReturnValueOnce(revisit.promise)
      .mockReturnValueOnce(refreshed.promise);
    vi.mocked(api.uploadFile)
      .mockReturnValueOnce(oldUpload.promise)
      .mockReturnValueOnce(newUpload.promise);
    const { container } = renderDirectory();
    await screen.findByText('first-root.txt');
    const oldPicker = container.querySelector('input[type="file"]')!;
    const original = new File(['old'], 'old.txt');
    fireEvent.change(oldPicker, { target: { files: [original] } });
    expect(api.uploadFile).toHaveBeenCalledWith(
      'team-files',
      'old.txt',
      original,
      'csrf-user',
      expect.objectContaining({ kind: 'files' }),
    );

    navigate('nested');
    await screen.findByText('nested.txt');
    navigate('');
    expectNoRow('nested.txt');
    expectNoRow('first-root.txt');
    expect(oldPicker).not.toBeInTheDocument();
    fireEvent.change(oldPicker, { target: { files: [new File(['late'], 'late.txt')] } });
    expect(api.uploadFile).toHaveBeenCalledTimes(1);
    await act(async () => revisit.resolve(listing('revisited.txt')));
    const newPicker = container.querySelector('input[type="file"]')!;
    const current = new File(['new'], 'new.txt');
    fireEvent.change(newPicker, { target: { files: [current] } });
    expect(api.uploadFile).toHaveBeenLastCalledWith(
      'team-files',
      'new.txt',
      current,
      'csrf-user',
      expect.objectContaining({ kind: 'files' }),
    );

    await act(async () => oldUpload.resolve({ ok: true }));
    expect(api.listFiles).toHaveBeenCalledTimes(3);
    expectDirectory('team-files', '', 'revisited.txt', 'v1');
    expect(screen.getByRole('button', { name: 'Upload' })).toBeDisabled();
    expect(screen.getByRole('progressbar', { name: 'Upload' })).toBeInTheDocument();

    await act(async () => newUpload.resolve({ ok: true }));
    expect(api.listFiles).toHaveBeenCalledTimes(4);
    await act(async () => refreshed.resolve(listing('new.txt')));
    expectDirectory('team-files', '', 'new.txt', 'v1');
    expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled();
  });

  it.each(['mkdir', 'rename', 'delete'] as const)(
    'ignores a delayed %s completion without closing the next directory dialog',
    async (operation) => {
      const mutation = deferred<unknown>();
      const currentMutation = deferred<unknown>();
      const refresh = deferred<FileListResponse>();
      const request =
        operation === 'mkdir'
          ? api.mkdir
          : operation === 'rename'
            ? api.renameUserFile
            : api.storageCommand;
      vi.mocked(request)
        .mockReturnValueOnce(mutation.promise)
        .mockReturnValueOnce(currentMutation.promise);
      vi.mocked(api.listFiles)
        .mockResolvedValueOnce(listing('root.txt'))
        .mockResolvedValueOnce(listing('alpha.txt', 'v-alpha'))
        .mockResolvedValueOnce(listing('beta.txt', 'v-beta'))
        .mockReturnValueOnce(refresh.promise);
      renderDirectory();
      await screen.findByText('root.txt');
      navigate('alpha');
      await screen.findByText('alpha.txt');

      function openDialog(name: string) {
        const button =
          operation === 'mkdir'
            ? 'New folder'
            : operation === 'rename'
              ? `Rename ${name}`
              : `Delete ${name}`;
        fireEvent.click(screen.getByRole('button', { name: button }));
        return within(screen.getByRole(operation === 'delete' ? 'alertdialog' : 'dialog'));
      }

      function submitDialog(dialog: ReturnType<typeof within>) {
        if (operation === 'delete') {
          fireEvent.click(dialog.getByRole('button', { name: 'Delete' }));
        } else {
          fireEvent.change(dialog.getByRole('textbox'), { target: { value: 'changed' } });
          fireEvent.submit(dialog.getByRole('textbox').closest('form')!);
        }
      }

      const alphaDialog = openDialog('alpha.txt');
      submitDialog(alphaDialog);
      if (operation === 'mkdir')
        expect(api.mkdir).toHaveBeenCalledWith('team-files', 'alpha/changed', 'csrf-user', 'files');
      if (operation === 'rename')
        expect(api.renameUserFile).toHaveBeenCalledWith(
          {
            share: 'team-files',
            path: 'alpha/alpha.txt',
            target: 'alpha/changed',
            version: 'v-alpha',
          },
          'csrf-user',
        );
      if (operation === 'delete')
        expect(api.storageCommand).toHaveBeenCalledWith(
          { operation: 'delete', share: 'team-files', path: 'alpha/alpha.txt', version: 'v-alpha' },
          'csrf-user',
          'files',
        );
      if (operation !== 'delete')
        fireEvent.click(alphaDialog.getByRole('button', { name: 'Cancel' }));
      navigate('beta');
      await screen.findByText('beta.txt');
      expectNoRow('alpha.txt');

      expectDirectory('team-files', 'beta', 'beta.txt', 'v-beta');
      const betaDialog = openDialog('beta.txt');
      await act(async () => mutation.resolve({ ok: true }));
      expect(api.listFiles).toHaveBeenCalledTimes(3);
      expect(screen.getByText('beta.txt')).toBeInTheDocument();
      expect(screen.getByLabelText('Directory path')).toHaveValue('beta');
      expect(
        screen.getByRole(operation === 'delete' ? 'alertdialog' : 'dialog'),
      ).toBeInTheDocument();

      submitDialog(betaDialog);
      expect(request).toHaveBeenCalledTimes(2);
      await act(async () => currentMutation.resolve({ ok: true }));
      expect(api.listFiles).toHaveBeenCalledTimes(4);
      expect(api.listFiles).toHaveBeenLastCalledWith(
        { share: 'team-files', path: 'beta', after: null },
        { csrf: 'csrf-user', signal: expect.any(AbortSignal) },
      );
      await act(async () => refresh.resolve(listing('updated.txt')));
      expectDirectory('team-files', 'beta', 'updated.txt', 'v1');
    },
  );
});

describe('VolumeK8sYamlCards', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it.each([
    [Number.MAX_SAFE_INTEGER, '9007199254740991'],
    [8 * 1024 ** 5, '8Pi'],
    [8 * 1024 ** 5 + 4096, '8796093022212Ki'],
    [2 ** 63 - 4096, '9007199254740988Ki'],
    [1024 ** 5, '1Pi'],
    [2 * 1024 ** 4, '2Ti'],
    [50 * 1024 ** 3, '50Gi'],
    [1.5 * 1024 ** 3, '1536Mi'],
    [512 * 1024 ** 2, '512Mi'],
    [1024 ** 3 + 512 * 1024, '1049088Ki'],
    [4096, '4Ki'],
    [1_500_000_000, '1500000000'],
    [513, '513'],
  ])('formats %i bytes as exact Kubernetes quantity %s', (bytes, expected) => {
    expect(formatK8sStorageQuantity(bytes)).toBe(expected);
  });

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY, 1.5])(
    'returns null for non-positive or non-integer capacity (%s)',
    (invalid) => {
      expect(formatK8sStorageQuantity(invalid)).toBeNull();
    },
  );

  it.each([2 ** 53 + 2, Number('9007199254740995'), 2 ** 63, 2 ** 64, Number.MAX_VALUE])(
    'rejects capacity outside the lossless block-volume range (%s)',
    (bytes) => {
      expect(formatK8sStorageQuantity(bytes)).toBeNull();
    },
  );

  it.each([
    [8 * 1024 ** 5, '8Pi'],
    [8 * 1024 ** 5 + 4096, '8796093022212Ki'],
    [2 ** 63 - 4096, '9007199254740988Ki'],
  ])('copies exact reported capacity %s above the safe-integer threshold', async (bytes, quantity) => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

    wrap(
      <VolumeK8sYamlCards
        volume={{
          id: 'vol-large',
          pvc_name: 'large-pvc',
          namespace: 'prod',
          capacity_bytes: bytes,
          tier: 'hot',
          storage_class: 'gamja-block',
          mount_state: 'mounted',
          volume_mode: 'Block',
          access_modes: ['ReadWriteOnce'],
        }}
      />,
    );

    await user.click(screen.getAllByRole('button', { name: 'Copy' })[1]);
    expect(writeTextSpy).toHaveBeenCalledTimes(1);
    const copiedPvc = writeTextSpy.mock.calls[0]?.[0] ?? '';
    expect(copiedPvc.split('\n').at(-1)).toBe(`      storage: ${quantity}`);
    expect(copiedPvc).not.toContain('# placeholder');
  });

  it.each([2 ** 53 + 2, Number('9007199254740995'), 2 ** 63, 2 ** 64 - 4096])(
    'withholds the PVC manifest instead of substituting capacity when %s cannot be guaranteed exact',
    async (bytes) => {
      const user = userEvent.setup();
      const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

      wrap(
        <VolumeK8sYamlCards
          volume={{
            id: 'vol-ambiguous',
            pvc_name: 'ambiguous-pvc',
            namespace: 'prod',
            capacity_bytes: bytes,
            tier: 'hot',
            storage_class: 'gamja-block',
            mount_state: 'mounted',
          }}
        />,
      );

      expect(screen.getByRole('alert')).toHaveTextContent('The reported capacity cannot be represented exactly');
      expect(screen.queryByText(/kind: PersistentVolumeClaim/)).not.toBeInTheDocument();
      expect(screen.queryByText(/10Gi/)).not.toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Copy' }));
      expect(writeTextSpy).toHaveBeenCalledExactlyOnceWith(expect.stringContaining('kind: StorageClass'));
    },
  );

  it.each([
    ['', '  storageClassName: ""'],
    [null, '  storageClassName: gamja-block # placeholder: storage_class not reported'],
    [undefined, '  storageClassName: gamja-block # placeholder: storage_class not reported'],
  ])('distinguishes a reported empty storage class from absent metadata (%s)', async (storageClass, expected) => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

    wrap(
      <VolumeK8sYamlCards
        volume={{
          id: 'vol-sc',
          pvc_name: 'sc-pvc',
          namespace: 'prod',
          capacity_bytes: 4096,
          tier: 'hot',
          storage_class: storageClass,
          mount_state: 'mounted',
          volume_mode: 'Block',
          access_modes: ['ReadWriteOnce'],
        }}
      />,
    );

    const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
    if (storageClass === '') {
      expect(copyButtons).toHaveLength(1);
      expect(screen.getByText('This volume explicitly has no StorageClass.')).toBeInTheDocument();
      expect(screen.queryByText(/kind: StorageClass/)).not.toBeInTheDocument();
    } else {
      expect(copyButtons).toHaveLength(2);
      expect(screen.getByText(/kind: StorageClass/)).toHaveTextContent('name: gamja-block # placeholder: storage_class not reported');
    }

    await user.click(copyButtons[copyButtons.length - 1]);
    expect(writeTextSpy).toHaveBeenCalledTimes(1);
    const copiedPvc = writeTextSpy.mock.calls[0]?.[0] ?? '';
    expect(copiedPvc).toContain('kind: PersistentVolumeClaim');
    expect(copiedPvc.split('\n')).toContain(expected);
    if (storageClass === '') {
      expect(copiedPvc).not.toContain('# placeholder');
    }
  });

  it('emits reported Block volumeMode, accessModes, and non-integer-GiB capacity without rounding', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

    wrap(
      <VolumeK8sYamlCards
        volume={{
          id: 'vol-block',
          pvc_name: 'pg-wal',
          namespace: 'prod',
          capacity_bytes: 1.5 * 1024 ** 3,
          tier: 'hot',
          storage_class: 'gamja-nvme',
          mount_state: 'mounted',
          volume_mode: 'Block',
          access_modes: ['ReadWriteOnce'],
        }}
      />,
    );

    const expectedPvc = `apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: pg-wal
  namespace: prod
spec:
  volumeMode: Block
  accessModes:
    - ReadWriteOnce
  storageClassName: gamja-nvme
  resources:
    requests:
      storage: 1536Mi`;

    const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyButtons[1]);
    expect(writeTextSpy).toHaveBeenCalledWith(expectedPvc);
    expect(expectedPvc).not.toContain('# placeholder');
  });

  it('emits Filesystem volumeMode, multi-access modes, and sub-GiB capacity accurately', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

    wrap(
      <VolumeK8sYamlCards
        volume={{
          id: 'vol-fs',
          pvc_name: 'shared-cache',
          namespace: 'ml',
          capacity_bytes: 512 * 1024 ** 2,
          tier: 'warm',
          storage_class: 'gamja-fs',
          mount_state: 'attached',
          volume_mode: 'Filesystem',
          access_modes: ['ReadWriteMany', 'ReadOnlyMany'],
        }}
      />,
    );

    const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyButtons[1]);
    const copiedPvc = writeTextSpy.mock.calls[0]?.[0] ?? '';
    expect(copiedPvc).toContain('  volumeMode: Filesystem');
    expect(copiedPvc).toContain('  accessModes:\n    - ReadWriteMany\n    - ReadOnlyMany');
    expect(copiedPvc).toContain('      storage: 512Mi');
    expect(copiedPvc).not.toContain('1Gi');
  });

  it('preserves exact byte capacity when not aligned to KiB/MiB/GiB', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

    wrap(
      <VolumeK8sYamlCards
        volume={{
          id: 'vol-exact',
          pvc_name: 'raw-bytes',
          namespace: 'bench',
          capacity_bytes: 1_500_000_000,
          tier: 'hot',
          storage_class: 'gamja-block',
          mount_state: 'detached',
          volume_mode: 'Block',
          access_modes: ['ReadWriteOncePod'],
        }}
      />,
    );

    const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyButtons[1]);
    const copiedPvc = writeTextSpy.mock.calls[0]?.[0] ?? '';
    expect(copiedPvc).toContain('      storage: 1500000000');
    expect(copiedPvc).toContain('    - ReadWriteOncePod');
  });

  it('explicitly marks missing optional metadata as placeholders instead of authoritative fields', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);

    wrap(
      <VolumeK8sYamlCards
        volume={{
          id: 'vol-minimal',
          capacity_bytes: 0,
          tier: '',
          mount_state: 'detached',
          access_modes: [],
        }}
      />,
    );

    const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyButtons[0]);
    const copiedSc = writeTextSpy.mock.calls[0]?.[0] ?? '';
    expect(copiedSc).toContain('name: gamja-block # placeholder: storage_class not reported');
    expect(copiedSc).toContain('tier: hot # placeholder: tier not reported');

    await user.click(copyButtons[1]);
    const copiedPvc = writeTextSpy.mock.calls[1]?.[0] ?? '';
    expect(copiedPvc).toContain('name: vol-minimal # placeholder: pvc_name not reported');
    expect(copiedPvc).toContain('namespace: default # placeholder: namespace not reported');
    expect(copiedPvc).toContain(
      '  # volumeMode: omitted by volume metadata (Kubernetes defaults to Filesystem)',
    );
    expect(copiedPvc).not.toMatch(/^\s+volumeMode:/m);
    expect(copiedPvc).toContain('    - ReadWriteOnce # placeholder: access_modes not reported');
    expect(copiedPvc).toContain(
      'storageClassName: gamja-block # placeholder: storage_class not reported',
    );
    expect(copiedPvc).toContain('storage: 10Gi # placeholder: capacity_bytes not reported');
  });
});

describe('UserTablesView query mode synchronization', () => {
  const SECOND_TABLE: TableOverviewView = {
    ...SAMPLE_TABLE,
    table_id: 2,
    name: 'accounts_kv',
    partition_key: { name: 'account_id', kind: 'String' },
    sort_key: null,
  };

  const FEATURE_BRANCH: BranchRef = {
    branch_id: 'exp/rag-v2',
    parent_branch: 'main',
    scope: { kind: 'table', target: SAMPLE_TABLE.name },
    base_generation: 2,
    base_timestamp_ms: 1_700_000_000_000,
    created_at_ms: 1_700_000_000_000,
    overlay_key_count: 1,
    status: 'active',
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserTables).mockResolvedValue({
      tables: [SAMPLE_TABLE, SECOND_TABLE],
      can_create: true,
    });
    vi.mocked(api.getUserEndpoints).mockResolvedValue({ table: 'https://table.gamja.local' });
    vi.mocked(api.listUserBranches).mockResolvedValue([FEATURE_BRANCH]);
    vi.mocked(api.queryUserTableItems).mockImplementation(async (table, query, _csrf, options) => ({
      items: [
        table === SECOND_TABLE.name
          ? {
              account_id: `${query.mode}:${query.pk ?? 'all'}`,
              branch: options?.branchName ?? 'main',
            }
          : {
              pk: `${query.mode}:${query.pk ?? 'all'}`,
              sk: query.sk ?? 'none',
              branch: options?.branchName ?? 'main',
              as_of: options?.asOfMs ?? null,
            },
      ],
      count: 1,
      next_cursor: null,
    }));
  });

  async function selectItemMode(user: ReturnType<typeof userEvent.setup>, label: 'Scan' | 'Query' | 'GetItem') {
    await user.click(screen.getByRole('combobox', { name: 'Item query mode' }));
    await user.click(await screen.findByRole('option', { name: label }));
  }

  it('resets displayed mode and key inputs to Scan on automatic reload when switching tables or reopening a table', async () => {
    const user = userEvent.setup();
    const { rerender } = wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName={SAMPLE_TABLE.name}
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('scan:all / none')).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Item query mode' })).toHaveTextContent('Scan');

    // Execute a Query with pk and sk on the first table.
    await selectItemMode(user, 'Query');
    fireEvent.change(screen.getByPlaceholderText('pk value'), { target: { value: 'doc#1' } });
    fireEvent.change(screen.getByPlaceholderText('sk (optional)'), { target: { value: 'v1' } });
    await user.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('query:doc#1 / v1')).toBeInTheDocument();
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SAMPLE_TABLE.name,
      { mode: 'query', limit: 100, pk: 'doc#1', sk: 'v1' },
      'csrf-user',
      undefined,
    );

    // Switch to a second table: automatic reload dispatches Scan and the form resets to Scan with empty keys.
    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <UserTablesView
            csrfToken="csrf-user"
            locale="en"
            selectedTableName={SECOND_TABLE.name}
            onSelectTableName={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );

    expect(await screen.findByText('scan:all')).toBeInTheDocument();
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SECOND_TABLE.name,
      { mode: 'scan', limit: 100 },
      'csrf-user',
      undefined,
    );
    expect(screen.getByRole('combobox', { name: 'Item query mode' })).toHaveTextContent('Scan');
    expect(screen.queryByPlaceholderText('account_id value')).not.toBeInTheDocument();

    // Selecting GetItem on the second table starts with an empty key input (no leaked pk from the first table).
    await selectItemMode(user, 'GetItem');
    const accountPkInput = screen.getByPlaceholderText('account_id value');
    expect(accountPkInput).toHaveValue('');
    fireEvent.change(accountPkInput, { target: { value: 'acct#9' } });

    // Even an unsubmitted GetItem draft resets cleanly on table list navigation + reopen.
    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <UserTablesView
            csrfToken="csrf-user"
            locale="en"
            selectedTableName={null}
            onSelectTableName={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );
    expect(await screen.findByText(SECOND_TABLE.name)).toBeInTheDocument();

    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <UserTablesView
            csrfToken="csrf-user"
            locale="en"
            selectedTableName={SECOND_TABLE.name}
            onSelectTableName={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );
    expect(await screen.findByText('scan:all')).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Item query mode' })).toHaveTextContent('Scan');
    await selectItemMode(user, 'Query');
    expect(screen.getByPlaceholderText('account_id value')).toHaveValue('');
  });

  it('resets displayed mode and key inputs to Scan on automatic reload when switching branch or As-Of timestamp', async () => {
    const user = userEvent.setup();
    wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName={SAMPLE_TABLE.name}
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('scan:all / none')).toBeInTheDocument();

    // Execute GetItem on main branch.
    await selectItemMode(user, 'GetItem');
    fireEvent.change(screen.getByPlaceholderText('pk value'), { target: { value: 'doc#7' } });
    fireEvent.change(screen.getByPlaceholderText('sk (optional)'), { target: { value: 'v2' } });
    await user.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('get:doc#7 / v2')).toBeInTheDocument();
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SAMPLE_TABLE.name,
      { mode: 'get', limit: 100, pk: 'doc#7', sk: 'v2' },
      'csrf-user',
      undefined,
    );

    // Switch branch: automatic reload dispatches Scan on exp/rag-v2 and resets the form to Scan.
    await user.click(screen.getByRole('combobox', { name: 'Select branch' }));
    await user.click(await screen.findByRole('option', { name: FEATURE_BRANCH.branch_id }));

    expect(await screen.findByText('scan:all / none')).toBeInTheDocument();
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SAMPLE_TABLE.name,
      { mode: 'scan', limit: 100 },
      'csrf-user',
      { branchName: FEATURE_BRANCH.branch_id },
    );
    expect(screen.getByRole('combobox', { name: 'Item query mode' })).toHaveTextContent('Scan');
    expect(screen.queryByPlaceholderText('pk value')).not.toBeInTheDocument();

    // Re-opening Query starts with cleared inputs, and changing As-Of also keeps form synchronized with Scan.
    await selectItemMode(user, 'Query');
    expect(screen.getByPlaceholderText('pk value')).toHaveValue('');
    expect(screen.getByPlaceholderText('sk (optional)')).toHaveValue('');
    fireEvent.change(screen.getByPlaceholderText('pk value'), { target: { value: 'doc#8' } });

    fireEvent.change(screen.getByLabelText('As-Of timestamp ms'), {
      target: { value: '1700000000500' },
    });
    await waitFor(() =>
      expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
        SAMPLE_TABLE.name,
        { mode: 'scan', limit: 100 },
        'csrf-user',
        { branchName: FEATURE_BRANCH.branch_id, asOfMs: 1700000000500 },
      ),
    );
    expect(screen.getByRole('combobox', { name: 'Item query mode' })).toHaveTextContent('Scan');
    expect(screen.queryByPlaceholderText('pk value')).not.toBeInTheDocument();
    await selectItemMode(user, 'GetItem');
    expect(screen.getByPlaceholderText('pk value')).toHaveValue('');
  });

  it('preserves manual Scan, Query, and GetItem execution including sort-key-less tables and tab switches', async () => {
    const user = userEvent.setup();
    const { rerender } = wrap(
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName={SAMPLE_TABLE.name}
        onSelectTableName={vi.fn()}
      />,
    );

    expect(await screen.findByText('scan:all / none')).toBeInTheDocument();

    // Manual Query trims whitespace and normalizes displayed inputs to the executed query.
    await selectItemMode(user, 'Query');
    fireEvent.change(screen.getByPlaceholderText('pk value'), { target: { value: '  doc#1  ' } });
    fireEvent.change(screen.getByPlaceholderText('sk (optional)'), { target: { value: '  v1  ' } });
    await user.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('query:doc#1 / v1')).toBeInTheDocument();
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SAMPLE_TABLE.name,
      { mode: 'query', limit: 100, pk: 'doc#1', sk: 'v1' },
      'csrf-user',
      undefined,
    );
    expect(screen.getByPlaceholderText('pk value')).toHaveValue('doc#1');
    expect(screen.getByPlaceholderText('sk (optional)')).toHaveValue('v1');

    // Switching tabs and returning to Items retains the active submitted Query mode and inputs.
    await user.click(screen.getByRole('tab', { name: 'Vector & Hybrid' }));
    await user.click(screen.getByRole('tab', { name: 'Items' }));
    expect(screen.getByRole('combobox', { name: 'Item query mode' })).toHaveTextContent('Query');
    expect(screen.getByPlaceholderText('pk value')).toHaveValue('doc#1');
    expect(screen.getByPlaceholderText('sk (optional)')).toHaveValue('v1');
    expect(screen.getByText('query:doc#1 / v1')).toBeInTheDocument();

    // Manual GetItem executes with pk and sk.
    await selectItemMode(user, 'GetItem');
    fireEvent.change(screen.getByPlaceholderText('pk value'), { target: { value: 'doc#2' } });
    fireEvent.change(screen.getByPlaceholderText('sk (optional)'), { target: { value: 'v9' } });
    await user.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('get:doc#2 / v9')).toBeInTheDocument();
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SAMPLE_TABLE.name,
      { mode: 'get', limit: 100, pk: 'doc#2', sk: 'v9' },
      'csrf-user',
      undefined,
    );

    // Manual Scan omits pk/sk and clears prior key inputs.
    await selectItemMode(user, 'Scan');
    await user.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('scan:all / none')).toBeInTheDocument();
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SAMPLE_TABLE.name,
      { mode: 'scan', limit: 100 },
      'csrf-user',
      undefined,
    );
    await selectItemMode(user, 'Query');
    expect(screen.getByPlaceholderText('pk value')).toHaveValue('');
    expect(screen.getByPlaceholderText('sk (optional)')).toHaveValue('');

    // Table without sort_key renders only pk input and omits sk from GetItem payload.
    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <UserTablesView
            csrfToken="csrf-user"
            locale="en"
            selectedTableName={SECOND_TABLE.name}
            onSelectTableName={vi.fn()}
          />
        </NotificationProvider>
      </TooltipProvider>,
    );
    expect(await screen.findByText('scan:all')).toBeInTheDocument();
    await selectItemMode(user, 'GetItem');
    expect(screen.queryByPlaceholderText(/optional/i)).not.toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText('account_id value'), {
      target: { value: 'acct#42' },
    });
    await user.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('get:acct#42')).toBeInTheDocument();
    expect(api.queryUserTableItems).toHaveBeenLastCalledWith(
      SECOND_TABLE.name,
      { mode: 'get', limit: 100, pk: 'acct#42' },
      'csrf-user',
      undefined,
    );
  });
});
