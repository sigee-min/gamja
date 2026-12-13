import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { PropsWithChildren } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import {
  INITIAL_TABLE_ITEMS_QUERY,
  TableItemsPanel,
} from '@/components/user/tables/TableItemsPanel';
import * as api from '@/lib/api';
import type { TableItemRecord, TableOverviewView } from '@/lib/types';
import { SAMPLE_TABLE } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    deleteUserTableItem: vi.fn(),
    updateUserTableItem: vi.fn(),
    putUserTableItem: vi.fn(),
  };
});

function Providers({ children }: PropsWithChildren) {
  return (
    <TooltipProvider>
      <NotificationProvider>{children}</NotificationProvider>
    </TooltipProvider>
  );
}

function renderPanel(table: TableOverviewView, items: TableItemRecord[]) {
  const onRunQuery = vi.fn();
  const onRefresh = vi.fn().mockResolvedValue(undefined);
  const onItemsMutated = vi.fn().mockResolvedValue(undefined);
  render(
    <TableItemsPanel
      activeTable={table}
      csrfToken="csrf-user"
      locale="en"
      branchRequestOptions={undefined}
      items={items}
      itemsLoading={false}
      itemsError={null}
      itemsUpdatedAt={null}
      submittedQuery={INITIAL_TABLE_ITEMS_QUERY}
      itemNavigation={{
        page: 1,
        hasNext: false,
        hasPrevious: false,
        canAdvance: false,
        first: vi.fn(),
        previous: vi.fn(),
        next: vi.fn(),
      }}
      onRunQuery={onRunQuery}
      onRefresh={onRefresh}
      onItemsMutated={onItemsMutated}
    />,
    { wrapper: Providers },
  );
  return { onRunQuery, onRefresh, onItemsMutated };
}

type KeySchemaCase = Pick<TableOverviewView, 'partition_key' | 'sort_key'> & { label: string };

interface DeleteCase extends KeySchemaCase {
  items: TableItemRecord[];
  expectedLabels: string[];
  targetIndex: number;
  expectedKeyPayload: TableItemRecord;
}

interface UpdateCase extends KeySchemaCase {
  key: TableItemRecord;
  otherKey: TableItemRecord;
  expectedKeyFields: Record<string, string>;
}

describe('TableItemsPanel and TableItemDialogs schema-aware key formatting', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.deleteUserTableItem).mockResolvedValue({ ok: true });
    vi.mocked(api.updateUserTableItem).mockResolvedValue({ ok: true });
  });

  it.each<DeleteCase>([
    {
      label: 'pk + custom sort key',
      partition_key: { name: 'pk', kind: 'S' },
      sort_key: { name: 'version', kind: 'S' },
      items: [
        { pk: 'doc#1', version: 'v1', body: 'first' },
        { pk: 'doc#1', version: 'v2', body: 'second' },
      ],
      expectedLabels: ['doc#1 / v1', 'doc#1 / v2'],
      targetIndex: 1,
      expectedKeyPayload: { pk: 'doc#1', version: 'v2' },
    },
    {
      label: 'custom partition key + sk',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: { name: 'sk', kind: 'S' },
      items: [
        { tenant_id: 'acme', sk: 'item#1', body: 'first' },
        { tenant_id: 'beta', sk: 'item#1', body: 'second' },
      ],
      expectedLabels: ['acme / item#1', 'beta / item#1'],
      targetIndex: 1,
      expectedKeyPayload: { tenant_id: 'beta', sk: 'item#1' },
    },
    {
      label: 'wholly custom partition and numeric sort keys',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: { name: 'revision', kind: 'N' },
      items: [
        { tenant_id: 'acme', revision: 0, body: 'zero' },
        { tenant_id: 'acme', revision: 7, body: 'seven' },
      ],
      expectedLabels: ['acme / 0', 'acme / 7'],
      targetIndex: 0,
      expectedKeyPayload: { tenant_id: 'acme', revision: 0 },
    },
    {
      label: 'swapped sk/pk schema names without alias guessing',
      partition_key: { name: 'sk', kind: 'S' },
      sort_key: { name: 'pk', kind: 'S' },
      items: [
        { sk: 'part-a', pk: 'sort-1', body: 'first' },
        { sk: 'part-a', pk: 'sort-2', body: 'second' },
      ],
      expectedLabels: ['part-a / sort-1', 'part-a / sort-2'],
      targetIndex: 1,
      expectedKeyPayload: { sk: 'part-a', pk: 'sort-2' },
    },
    {
      label: 'special property names as composite keys',
      partition_key: { name: '__proto__', kind: 'S' },
      sort_key: { name: 'constructor', kind: 'S' },
      items: [
        { ['__proto__']: 'part-a', constructor: 'sort', body: 'first' },
        { ['__proto__']: 'part-b', constructor: 'sort', body: 'second' },
      ],
      expectedLabels: ['part-a / sort', 'part-b / sort'],
      targetIndex: 1,
      expectedKeyPayload: { ['__proto__']: 'part-b', constructor: 'sort' },
    },
    {
      label: 'special property name as sort key',
      partition_key: { name: 'toString', kind: 'S' },
      sort_key: { name: '__proto__', kind: 'S' },
      items: [
        { toString: 'part', ['__proto__']: 'sort-a', body: 'first' },
        { toString: 'part', ['__proto__']: 'sort-b', body: 'second' },
      ],
      expectedLabels: ['part / sort-a', 'part / sort-b'],
      targetIndex: 0,
      expectedKeyPayload: { toString: 'part', ['__proto__']: 'sort-a' },
    },
    {
      label: 'delimiter-bearing components in wholly custom schemas',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: { name: 'record_id', kind: 'S' },
      items: [
        { tenant_id: 'a / b', record_id: 'c' },
        { tenant_id: 'a', record_id: 'b / c' },
        { tenant_id: 'a /', record_id: 'c' },
        { tenant_id: 'a', record_id: '/ c' },
      ],
      expectedLabels: ['"a / b" / c', 'a / "b / c"', '"a /" / c', 'a / "/ c"'],
      targetIndex: 1,
      expectedKeyPayload: { tenant_id: 'a', record_id: 'b / c' },
    },
    {
      label: 'present-empty, literal dash, and missing sort slots',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: { name: 'record_id', kind: 'S' },
      items: [
        { tenant_id: 'a', record_id: '' },
        { tenant_id: 'a', record_id: '-' },
        { tenant_id: 'a' },
      ],
      expectedLabels: ['a / ""', 'a / "-"', 'a / -'],
      targetIndex: 0,
      expectedKeyPayload: { tenant_id: 'a', record_id: '' },
    },
    {
      label: 'present-empty, literal dash, and missing partition slots',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: { name: 'record_id', kind: 'S' },
      items: [
        { tenant_id: '', record_id: 'c' },
        { tenant_id: '-', record_id: 'c' },
        { record_id: 'c' },
      ],
      expectedLabels: ['"" / c', '"-" / c', '- / c'],
      targetIndex: 0,
      expectedKeyPayload: { tenant_id: '', record_id: 'c' },
    },
    {
      label: 'single custom partition key ignoring decoy pk/sk attributes',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: null,
      items: [
        { tenant_id: 'acme', pk: 'decoy-pk', sk: 'decoy-sk' },
        { tenant_id: 'beta', pk: 'decoy-pk', sk: 'decoy-sk' },
      ],
      expectedLabels: ['acme', 'beta'],
      targetIndex: 1,
      expectedKeyPayload: { tenant_id: 'beta' },
    },
  ])(
    'displays all declared key parts unambiguously in rows and delete confirmation for $label',
    async ({ partition_key, sort_key, items, expectedLabels, targetIndex, expectedKeyPayload }) => {
      const user = userEvent.setup();
      const table: TableOverviewView = {
        ...SAMPLE_TABLE,
        partition_key,
        sort_key,
      };
      const { onRunQuery, onRefresh, onItemsMutated } = renderPanel(table, items);

      const rows = screen.getAllByRole('row').slice(1);
      expect(rows).toHaveLength(items.length);
      const actualLabels = rows.map((row) => within(row).getAllByRole('cell')[0].textContent);
      expect(actualLabels).toEqual(expectedLabels);
      expect(new Set(actualLabels).size).toBe(items.length);

      // Verify the confirmation for every displayed identifier, not only the deleted row.
      for (const [idx, row] of rows.entries()) {
        if (idx === targetIndex) continue;
        await user.click(within(row).getByRole('button', { name: 'Delete item' }));
        const confirmation = await screen.findByRole('alertdialog');
        expect(confirmation).toHaveAccessibleDescription(`Delete item ${expectedLabels[idx]}?`);
        await user.click(within(confirmation).getByRole('button', { name: 'Cancel' }));
      }

      const targetRow = rows[targetIndex];
      await user.click(within(targetRow).getByRole('button', { name: 'Delete item' }));

      const dialog = await screen.findByRole('alertdialog');
      expect(dialog).toHaveAccessibleDescription(`Delete item ${expectedLabels[targetIndex]}?`);

      await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
      expect(api.deleteUserTableItem).toHaveBeenCalledTimes(1);
      expect(onItemsMutated).toHaveBeenCalledTimes(1);
      expect(onRefresh).not.toHaveBeenCalled();
      expect(onRunQuery).not.toHaveBeenCalled();
      expect(api.deleteUserTableItem).toHaveBeenCalledWith(
        table.name,
        expectedKeyPayload,
        'csrf-user',
        undefined,
      );
      const actualKey = vi.mocked(api.deleteUserTableItem).mock.calls[0][1];
      expect(Object.keys(actualKey)).toEqual(Object.keys(expectedKeyPayload));
      expect(JSON.stringify(actualKey)).toBe(JSON.stringify(expectedKeyPayload));
    },
  );

  it.each<UpdateCase>([
    {
      label: 'mixed-naming schema',
      partition_key: { name: 'pk', kind: 'S' },
      sort_key: { name: 'version', kind: 'S' },
      key: { pk: 'doc#1', version: 'v1' },
      otherKey: { pk: 'doc#1', version: 'v2' },
      expectedKeyFields: { pk: 'doc#1', version: 'v1' },
    },
    {
      label: 'special partition and sort property names',
      partition_key: { name: '__proto__', kind: 'S' },
      sort_key: { name: 'constructor', kind: 'S' },
      key: { ['__proto__']: 'part-a', constructor: 'sort' },
      otherKey: { ['__proto__']: 'part-b', constructor: 'sort' },
      expectedKeyFields: { ['__proto__']: 'part-a', constructor: 'sort' },
    },
    {
      label: 'special sort property name',
      partition_key: { name: 'toString', kind: 'S' },
      sort_key: { name: '__proto__', kind: 'S' },
      key: { toString: 'part', ['__proto__']: 'sort-a' },
      otherKey: { toString: 'part', ['__proto__']: 'sort-b' },
      expectedKeyFields: { toString: 'part', ['__proto__']: 'sort-a' },
    },
    {
      label: 'delimiter-bearing string and numeric sort keys',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: { name: 'revision', kind: 'N' },
      key: { tenant_id: 'a / b', revision: 0 },
      otherKey: { tenant_id: 'a / b', revision: 7 },
      expectedKeyFields: { tenant_id: '"a / b"', revision: '0' },
    },
    {
      label: 'control characters and literal escapes in string keys',
      partition_key: { name: 'pk', kind: 'S' },
      sort_key: { name: 'sk', kind: 'S' },
      key: { pk: 'doc\u00001', sk: 'doc\\u00001' },
      otherKey: { pk: 'doc1', sk: 'doc\u00001' },
      expectedKeyFields: { pk: '"doc\\u00001"', sk: '"doc\\\\u00001"' },
    },
    {
      label: 'single partition key containing a slash',
      partition_key: { name: 'tenant_id', kind: 'S' },
      sort_key: null,
      key: { tenant_id: 'a/b' },
      otherKey: { tenant_id: 'a / b' },
      expectedKeyFields: { tenant_id: 'a/b' },
    },
  ])(
    'preserves schema-named key payload on UpdateItem edits for $label',
    async ({ partition_key, sort_key, key, otherKey, expectedKeyFields }) => {
      const user = userEvent.setup();
      const table: TableOverviewView = { ...SAMPLE_TABLE, partition_key, sort_key };
      const items = [{ ...key, body: 'before' }, { ...otherKey, body: 'other' }];
      const { onRunQuery, onRefresh, onItemsMutated } = renderPanel(table, items);

      const rows = screen.getAllByRole('row').slice(1);
      expect(within(rows[0]).getAllByRole('cell')[0].textContent).toBe(
        Object.values(expectedKeyFields).join(' / '),
      );
      await user.click(within(rows[0]).getByRole('button', { name: 'Edit item' }));

      const dialog = within(await screen.findByRole('dialog'));
      expect(Object.keys(expectedKeyFields)).toEqual(Object.keys(key));
      for (const [keyName, expectedValue] of Object.entries(expectedKeyFields)) {
        const keyInput = dialog.getByLabelText(keyName);
        expect(keyInput).toHaveAttribute('readonly');
        expect(keyInput).toHaveValue(expectedValue);
      }

      const editor = dialog.getByRole('textbox', { name: 'Tagged attribute JSON' });
      expect(JSON.parse((editor as HTMLTextAreaElement).value)).toEqual({ body: 'before' });
      const updates = { body: 'after' };
      await user.clear(editor);
      await user.paste(JSON.stringify(updates));
      await user.click(dialog.getByRole('button', { name: 'Apply Patch' }));

      expect(api.updateUserTableItem).toHaveBeenCalledTimes(1);
      expect(onItemsMutated).toHaveBeenCalledTimes(1);
      expect(onRefresh).not.toHaveBeenCalled();
      expect(onRunQuery).not.toHaveBeenCalled();
      expect(api.updateUserTableItem).toHaveBeenCalledWith(
        table.name,
        key,
        updates,
        'csrf-user',
        undefined,
      );
      const [, actualKey, actualUpdates] = vi.mocked(api.updateUserTableItem).mock.calls[0];
      expect(Object.keys(actualKey)).toEqual(Object.keys(key));
      expect(JSON.stringify(actualKey)).toBe(JSON.stringify(key));
      expect(JSON.stringify(actualUpdates)).toBe(JSON.stringify(updates));
    },
  );
});
