import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as React from 'react';
import type { PropsWithChildren } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import {
  INITIAL_TABLE_ITEMS_QUERY,
  TableItemsPanel,
} from '@/components/user/tables/TableItemsPanel';
import { VectorHybridWorkbench } from '@/components/user/tables/VectorHybridWorkbench';
import { VectorSdkSnippets } from '@/components/user/tables/VectorResultsPanel';
import * as api from '@/lib/api';
import type { TableOverviewView } from '@/lib/types';
import { UserTablesView } from '@/views/user/UserTablesView';
import { SAMPLE_TABLE } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getUserTables: vi.fn(),
    getUserEndpoints: vi.fn(),
    queryUserTableItems: vi.fn(),
    listUserBranches: vi.fn(),
  };
});

function Providers({ children }: PropsWithChildren) {
  return (
    <TooltipProvider>
      <NotificationProvider>{children}</NotificationProvider>
    </TooltipProvider>
  );
}

function ItemsPanel({ table }: { table: TableOverviewView }) {
  return (
    <TableItemsPanel
      activeTable={table}
      csrfToken="csrf-user"
      locale="en"
      branchRequestOptions={undefined}
      items={[]}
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
      onRunQuery={vi.fn()}
      onRefresh={vi.fn().mockResolvedValue(undefined)}
      onItemsMutated={vi.fn().mockResolvedValue(undefined)}
    />
  );
}

function snippets(container: HTMLElement) {
  const [boto3, rag] = container.querySelectorAll('pre');
  return { boto3: boto3.textContent ?? '', rag: rag.textContent ?? '' };
}

describe('table SDK examples and PutItem editor schema', () => {
  it.each([
    {
      label: 'string partition key without sort key',
      partition_key: { name: 'tenant', kind: 'S' },
      sort_key: undefined,
      document: { tenant: { S: 'item#1' } },
      boto3Key: '{"tenant": {"S": "item#1"}}',
    },
    {
      label: 'number partition key without sort key',
      partition_key: { name: 'account', kind: 'N' },
      sort_key: null,
      document: { account: { N: '1' } },
      boto3Key: '{"account": {"N": "1"}}',
    },
    {
      label: 'binary partition key without sort key',
      partition_key: { name: 'digest', kind: 'B' },
      sort_key: undefined,
      document: { digest: { B: 'AQ==' } },
      boto3Key: '{"digest": {"B": b64decode("AQ==")}}',
    },
    {
      label: 'default two-string-key table',
      partition_key: SAMPLE_TABLE.partition_key,
      sort_key: SAMPLE_TABLE.sort_key,
      document: { pk: { S: 'item#1' }, sk: { S: 'v1' } },
      boto3Key: '{"pk": {"S": "item#1"}, "sk": {"S": "v1"}}',
    },
    {
      label: 'Rust wire String and Number keys',
      partition_key: { name: 'tenant', kind: 'String' },
      sort_key: { name: 'revision', kind: 'Number' },
      document: { tenant: { S: 'item#1' }, revision: { N: '1' } },
      boto3Key: '{"tenant": {"S": "item#1"}, "revision": {"N": "1"}}',
    },
    {
      label: 'Rust wire Binary and String keys',
      partition_key: { name: 'hash', kind: 'Binary' },
      sort_key: { name: 'version', kind: 'String' },
      document: { hash: { B: 'AQ==' }, version: { S: 'v1' } },
      boto3Key: '{"hash": {"B": b64decode("AQ==")}, "version": {"S": "v1"}}',
    },
    {
      label: 'numeric and binary composite key',
      partition_key: { name: 'account', kind: 'N' },
      sort_key: { name: 'digest', kind: 'B' },
      document: { account: { N: '1' }, digest: { B: 'AQ==' } },
      boto3Key: '{"account": {"N": "1"}, "digest": {"B": b64decode("AQ==")}}',
    },
  ])(
    'uses every required key with the right value for $label',
    async ({ partition_key, sort_key, document, boto3Key }) => {
      const user = userEvent.setup();
      const table = { ...SAMPLE_TABLE, partition_key, sort_key };
      const { container } = render(
        <>
          <VectorSdkSnippets
            activeTable={table}
            tableEndpoint="https://table.example.test:8000"
            denseIndex="vec_idx"
          />
          <ItemsPanel table={table} />
        </>,
        { wrapper: Providers },
      );

      const { boto3 } = snippets(container);
      expect(boto3).toContain(`ddb.put_item(TableName="docs_rag", Item=${boto3Key})`);
      expect(boto3).toContain(`ddb.get_item(TableName="docs_rag", Key=${boto3Key})`);
      if (boto3Key.includes('b64decode')) {
        expect(boto3).toContain('from base64 import b64decode');
      } else {
        expect(boto3).not.toContain('b64decode');
      }
      await user.click(screen.getByRole('button', { name: 'PutItem' }));
      expect(screen.getByRole('textbox', { name: 'Item JSON' })).toHaveValue(
        JSON.stringify(document, null, 2),
      );
    },
  );

  it.each(['', '  '])('uses an explicit endpoint placeholder for %j', (tableEndpoint) => {
    const { container } = render(
      <VectorSdkSnippets
        activeTable={SAMPLE_TABLE}
        tableEndpoint={tableEndpoint}
        denseIndex="vec_idx"
      />,
      { wrapper: Providers },
    );
    const { boto3, rag } = snippets(container);
    expect(boto3).toContain('endpoint_url="<TABLE_ENDPOINT_URL>"');
    expect(rag).toContain('GamjaClient("<TABLE_ENDPOINT_URL>")');
    expect(boto3).not.toContain('https://');
    expect(rag).not.toContain('https://');
  });

  it('seeds a fresh PutItem document after switching to a different key schema', async () => {
    const user = userEvent.setup();
    const { rerender } = render(<ItemsPanel table={SAMPLE_TABLE} />, { wrapper: Providers });
    await user.click(screen.getByRole('button', { name: 'PutItem' }));
    expect(screen.getByRole('textbox', { name: 'Item JSON' })).toHaveValue(
      JSON.stringify({ pk: { S: 'item#1' }, sk: { S: 'v1' } }, null, 2),
    );
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    rerender(
      <ItemsPanel
        table={{
          ...SAMPLE_TABLE,
          table_id: 2,
          name: 'other_table',
          partition_key: { name: 'id', kind: 'Number' },
          sort_key: null,
        }}
      />,
    );
    await user.click(screen.getByRole('button', { name: 'PutItem' }));
    expect(screen.getByRole('textbox', { name: 'Item JSON' })).toHaveValue(
      JSON.stringify({ id: { N: '1' } }, null, 2),
    );
  });

  it('copies the displayed snippets and follows the selected dense index and table', async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    const table: TableOverviewView = {
      ...SAMPLE_TABLE,
      vector_indexes: [
        { ...SAMPLE_TABLE.vector_indexes[0], dimension: 1 },
        { ...SAMPLE_TABLE.vector_indexes[0], name: 'large_idx', dimension: 4096 },
      ],
    };
    const endpoint = 'https://table.example.test:8000';
    const workbench = (activeTable: TableOverviewView) => (
      <VectorHybridWorkbench
        activeTable={activeTable}
        tableEndpoint={endpoint}
        csrfToken="csrf-user"
        branchRequestOptions={undefined}
      />
    );
    const { container, rerender } = render(workbench(table), { wrapper: Providers });
    expect(snippets(container).boto3).toContain(`endpoint_url="${endpoint}"`);
    expect(snippets(container).rag).toContain(`GamjaClient("${endpoint}")`);
    expect(snippets(container).rag).toContain('dense_index="vec_idx"');
    expect(snippets(container).rag).toContain('dense_vector=[0.1] * 1');

    await user.click(screen.getByRole('combobox', { name: 'Dense index' }));
    await user.click(await screen.findByRole('option', { name: 'large_idx (4096d)' }));
    const selected = snippets(container);
    expect(selected.rag).toContain('exactly 4096 dimensions');
    expect(selected.rag).toContain('dense_index="large_idx"');
    expect(selected.rag).toContain('dense_vector=[0.1] * 4096');
    expect(selected.rag.length).toBeLessThan(500);
    const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
    await user.click(copyButtons[0]);
    expect(writeText).toHaveBeenLastCalledWith(selected.boto3);
    await user.click(copyButtons[1]);
    expect(writeText).toHaveBeenLastCalledWith(selected.rag);

    const nextTable: TableOverviewView = {
      ...table,
      table_id: 2,
      name: 'other_table',
      partition_key: { name: 'id', kind: 'Number' },
      sort_key: null,
      vector_indexes: [],
    };
    rerender(workbench(nextTable));
    const next = snippets(container);
    expect(next.boto3).toContain('TableName="other_table", Item={"id": {"N": "1"}}');
    expect(next.rag).toContain('No dense vector index selected');
    expect(next.rag).not.toContain('dense_vector=');
    expect(next.rag).not.toContain('4096');
  });
});

describe('UserTablesView endpoint discovery refresh', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [SAMPLE_TABLE] });
    vi.mocked(api.queryUserTableItems).mockResolvedValue({ items: [] });
    vi.mocked(api.listUserBranches).mockResolvedValue([]);
  });

  function Harness() {
    const [selectedTableName, setSelectedTableName] = React.useState<string | null>(null);
    return (
      <UserTablesView
        csrfToken="csrf-user"
        locale="en"
        selectedTableName={selectedTableName}
        onSelectTableName={setSelectedTableName}
      />
    );
  }

  it('clears a previously discovered endpoint on a successful empty response while preserving it on failure', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserEndpoints)
      .mockResolvedValueOnce({
        table: 'https://table.example.test:8000',
        dynamodb: 'https://ddb.example.test:8000',
      })
      .mockRejectedValueOnce(new Error('discovery offline'))
      .mockResolvedValueOnce({ table: '   ', dynamodb: 'https://ddb.example.test:8000' })
      .mockResolvedValueOnce({});

    const { container } = render(<Harness />, { wrapper: Providers });

    await user.click(await screen.findByText(SAMPLE_TABLE.name));
    await user.click(screen.getByRole('tab', { name: /vector/i }));
    expect(snippets(container).boto3).toContain('endpoint_url="https://table.example.test:8000"');
    expect(snippets(container).rag).toContain('GamjaClient("https://table.example.test:8000")');

    // Discovery failure keeps the last-known endpoint.
    await user.click(screen.getByRole('button', { name: /tables/i }));
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    await waitFor(() => expect(api.getUserEndpoints).toHaveBeenCalledTimes(2));
    await user.click(await screen.findByText(SAMPLE_TABLE.name));
    await user.click(screen.getByRole('tab', { name: /vector/i }));
    expect(snippets(container).boto3).toContain('endpoint_url="https://table.example.test:8000"');

    // Usable dynamodb URL is used when table URL is blank.
    await user.click(screen.getByRole('button', { name: /tables/i }));
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    await waitFor(() => expect(api.getUserEndpoints).toHaveBeenCalledTimes(3));
    await user.click(await screen.findByText(SAMPLE_TABLE.name));
    await user.click(screen.getByRole('tab', { name: /vector/i }));
    expect(snippets(container).boto3).toContain('endpoint_url="https://ddb.example.test:8000"');

    // Successful empty discovery response clears the stale endpoint to the placeholder.
    await user.click(screen.getByRole('button', { name: /tables/i }));
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    await waitFor(() => expect(api.getUserEndpoints).toHaveBeenCalledTimes(4));
    await user.click(await screen.findByText(SAMPLE_TABLE.name));
    await user.click(screen.getByRole('tab', { name: /vector/i }));
    expect(snippets(container).boto3).toContain('endpoint_url="<TABLE_ENDPOINT_URL>"');
    expect(snippets(container).rag).toContain('GamjaClient("<TABLE_ENDPOINT_URL>")');
    expect(snippets(container).boto3).not.toContain('https://');
    expect(snippets(container).rag).not.toContain('https://');
  });
});
