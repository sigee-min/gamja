import { render, screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, it, expect, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import DataBrowser from '@/views/user/browser';
import { setLocale } from '@/lib/i18n';
import { collectionName, services, type Service } from '@/views/user/browser/source';

afterEach(() => vi.unstubAllGlobals());

function mount() {
  const requests = vi.fn(async (url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body ?? '{}'));
    const service = services.find(
      (s) =>
        url.includes('browser=' + s.toLowerCase()) || url.includes('/' + s.toLowerCase() + '/'),
    )!;
    const op =
      body.operation ??
      (url.endsWith('/tables?browser=' + service.toLowerCase())
        ? 'containers'
        : url.split('/').pop());
    const name = service + '-resource';
    const collection = {
      id: service === 'KV' ? '0' : 'rows',
      name: service + '-rows',
      container_id: name,
      kind: 'rows',
    };
    const key =
      service === 'KV'
        ? { type: 'bytes', value: [0, 255] }
        : { type: 'int', value: '9007199254740993' };
    const row = [key, { type: 'string', value: service + '-value' }];
    switch (op) {
      case 'containers':
        return Response.json({
          containers: [{ name, id: name, kind: service === 'RDB' ? 'database' : 'container' }],
        });
      case 'collections':
        return Response.json({ collections: [collection] });
      case 'page':
        return Response.json({
          schema: {
            collection,
            fields: [
              { name: 'id', is_key: true, data_type: key.type },
              { name: 'payload', is_key: false, data_type: 'string' },
            ],
            paging_supported: true,
            key_fields: ['id'],
          },
          rows: [row],
          next_cursor: body.request?.cursor ? undefined : 'opaque/+=',
          truncated: false,
        });
      case 'item':
        return Response.json({ item: row });
      default:
        throw Error(url);
    }
  });
  vi.stubGlobal('fetch', requests);
  const user = userEvent.setup();
  render(<DataBrowser locale="en" csrf="session-1495" bucket={null} table={null} stacks={false} />, {
    wrapper: ({ children }) => (
      <TooltipProvider><NotificationProvider>{children}</NotificationProvider></TooltipProvider>
    ),
  });
  async function browse(service: Service) {
    await user.click(screen.getByRole('button', { name: new RegExp('^' + service + '$') }));
    if (service === 'RDB') {
      await user.type(screen.getByLabelText('Resource ARN'), 'cluster');
      await user.type(screen.getByLabelText('Secret ARN'), 'secret');
      await user.click(screen.getByText('Connect'));
    }
    await user.click(await screen.findByText(new RegExp(service + '-resource$')));
    await user.click(await screen.findByText(service + '-rows'));
    const grid = within(await screen.findByRole('table', { name: `Rows of ${service} / ${service}-resource / ${service}-rows` }));
    expect(grid.getByText(service + '-value')).toBeVisible();
    return grid;
  }
  return { user, browse, requests };
}

it('uses one lazy tree, session and typed grid across all five stores', async () => {
  const { user, browse, requests } = mount();
  expect(requests).not.toHaveBeenCalled();
  const tree = screen.getByRole('navigation', { name: 'Data sources' });
  for (const service of services) {
    const grid = await browse(service);
    expect(grid.getByText(service === 'KV' ? '\\x00ff' : '9007199254740993')).toBeVisible();
    await user.click(grid.getByText(service === 'KV' ? '\\x00ff' : '9007199254740993'));
    await user.click(await screen.findByText('Copy JSON'));
    expect(await navigator.clipboard.readText()).toContain(service + '-value');
    await user.click(screen.getByText('Copy CLI'));
    const cli = await navigator.clipboard.readText();
    expect(cli).toContain('curl ');
    expect(cli).not.toContain('session-1495');
    expect(cli).toContain(service === 'KV' ? '[0,255]' : '9007199254740993');
    await user.click(screen.getByLabelText('Close'));
    expect(screen.getByRole('navigation', { name: 'Data sources' })).toBe(tree);
  }
  for (const [, init] of requests.mock.calls) {
    expect(init.credentials).toBe('same-origin');
    if (init.method === 'POST')
      expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('session-1495');
  }
});

it('names the rows of a bucket or a table in the chosen language and keeps names from the server', () => {
  const name = (kind: string, name: string) => collectionName({ id: name, container_id: 'c', kind, name });
  setLocale('ko');
  try {
    expect([name('objects', 'Objects'), name('items', 'Items')]).toEqual(['오브젝트', '항목']);
    expect(name('table', 'Items')).toBe('Items');
  } finally {
    setLocale('en');
  }
});

it('puts each wide bucket table in a named region that the keyboard can scroll', async () => {
  const { user, browse } = mount();
  const grid = await browse('S3');
  grid.getByRole('button', { name: '9007199254740993' }).focus();
  await user.tab({ shift: true });
  expect(screen.getByRole('region', { name: 'Rows of S3 / S3-resource / S3-rows' })).toHaveFocus();
  for (const [tab, name] of [['Projections', 'Unified Projections'], ['Auto-RAG', 'RAG Playground']]) {
    await user.click(screen.getByRole('tab', { name: tab }));
    const region = await screen.findByRole('region', { name });
    expect(within(region).getByRole('table', { name })).toBeVisible();
    region.focus();
    expect(region).toHaveFocus();
  }
});

it('filters and chooses columns locally and sends only server cursors when paging', async () => {
  const { user, browse, requests } = mount();
  await browse('Table');
  const before = requests.mock.calls.length;
  await user.type(screen.getByLabelText('Filter this page'), 'missing');
  expect(screen.queryByText('Table-value')).toBeNull();
  await user.clear(screen.getByLabelText('Filter this page'));
  await user.click(screen.getByText('Columns'));
  await user.click(screen.getByLabelText('payload'));
  expect(screen.queryByText('Table-value')).toBeNull();
  expect(requests).toHaveBeenCalledTimes(before);
  await user.click(screen.getByText('Next page'));
  await waitFor(() => expect(requests).toHaveBeenCalledTimes(before + 1));
  expect(JSON.parse(String(requests.mock.lastCall![1].body)).request.cursor).toBe('opaque/+=');
  await user.type(screen.getByLabelText('Partition key'), 'products');
  await user.click(screen.getByText('Query'));
  expect(JSON.parse(String(requests.mock.lastCall![1].body))).toMatchObject({
    partition: 'products',
    request: { cursor: null },
  });
});

it('searches unexpanded resources and links a denied request to the debugger', async () => {
  const { user, requests } = mount();
  requests.mockResolvedValueOnce(
    Response.json({ code: 'AccessDenied', request_id: 'r-1495', error: 'Denied' }, { status: 403 }),
  );
  await user.type(screen.getByLabelText('Resource name'), 'Vector-rows');
  await user.click(screen.getByText('Search'));
  expect(await screen.findByText('Vector-rows')).toBeVisible();
  expect(screen.queryByText('KV-rows')).toBeNull();
  expect(await screen.findByText('Request ID: r-1495')).toBeVisible();
  expect(screen.getByRole('link', { name: 'See why it was denied' })).toHaveAttribute(
    'href',
    '#/denials?request_id=r-1495',
  );
});

it('retires a failed page on refresh and keeps a stale row visible until retry succeeds', async () => {
  const { user, browse, requests } = mount();
  await browse('S3');
  requests.mockResolvedValueOnce(Response.json({ error: 'Catalog busy' }, { status: 503 }));
  await user.click(screen.getByText('Refresh'));
  expect(await screen.findByText('Catalog busy')).toBeVisible();
  expect(screen.getByText('S3-value')).toBeVisible();
  expect(screen.getByText('Next page')).toBeDisabled();
  await user.click(screen.getByText('Refresh'));
  await waitFor(() => expect(screen.queryByText('Catalog busy')).toBeNull());
  expect(screen.getByText('Next page')).toBeEnabled();
});

it('keeps a binary KV key and its detail cursor separate from the scan cursor', async () => {
  const { user, browse, requests } = mount();
  const grid = await browse('KV');
  requests.mockResolvedValueOnce(
    Response.json({
      item: [
        { type: 'string', value: 'set' },
        { type: 'int', value: '500' },
        { type: 'array', value: [] },
        { type: 'string', value: '73' },
        { type: 'bool', value: false },
      ],
    }),
  );
  await user.click(grid.getByText('\\x00ff'));
  await user.click(await screen.findByText('Next values'));
  expect(JSON.parse(String(requests.mock.lastCall![1].body))).toEqual({
    cluster: 'KV-resource',
    db: 0,
    key: { type: 'bytes', value: [0, 255] },
    cursor: '73',
  });
});

it('uses only the confirmed RDB connection and shows the no-key notice', async () => {
  const { user, browse, requests } = mount();
  await browse('RDB');
  await user.type(screen.getByLabelText('Resource ARN'), '-draft');
  requests
    .mockResolvedValueOnce(Response.json({ code: 'PagingUnavailable' }, { status: 400 }))
    .mockResolvedValueOnce(
      Response.json({
        fields: [],
        key_fields: [],
        paging_supported: false,
        notice: 'No primary key',
      }),
    );
  await user.click(screen.getByText('Refresh'));
  expect(await screen.findByText('No primary key')).toBeVisible();
  expect(JSON.parse(String(requests.mock.lastCall![1].body)).resource_arn).toBe('cluster');
  expect(screen.getByText('Next page')).toBeDisabled();
  await user.click(screen.getByText('Connect'));
  expect(screen.queryByRole('table')).toBeNull();
});
