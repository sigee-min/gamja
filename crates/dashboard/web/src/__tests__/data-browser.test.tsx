import { render, screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, it, expect, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import DataBrowser from '@/views/user/browser';
import { setLocale } from '@/lib/i18n';
import { collectionName, rowCommand, services, type Cell, type Service } from '@/views/user/browser/source';

afterEach(() => vi.unstubAllGlobals());
afterEach(() => setLocale('en'));

const keyed = ['Table-resource', 'Vector-resource'].map((name) => ({ name, partition_key: { name: 'order' } }));
function mount(tables = keyed, status = 200) {
  const requests = vi.fn(async (url: string, init: RequestInit) => {
    if (url === '/console/api/user/tables') return Response.json({ tables }, { status });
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
        : { type: service === 'RDB' ? 'int' : 'string', value: '9007199254740993' };
    const item = { type: 'json', value: { order: { N: '9007199254740993' } } };
    const width = /Table|Vector/.test(service) ? 3 : 2;
    const row = [key, { type: 'string', value: service + '-value' }, item].slice(0, width);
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
              { name: 'item', is_key: false, data_type: 'DynamoDB JSON' },
            ].slice(0, width),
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
    if (service === 'KV' || service === 'RDB') {
      expect(screen.queryByRole('link', { name: 'Open Credentials' })).toBeNull();
      expect(screen.queryByText(/curl|aws|terminal/i)).toBeNull();
    } else {
      await user.click(await screen.findByText('Copy command'));
      const command = await navigator.clipboard.readText();
      const s3 = `aws s3 cp --region "\${AWS_REGION:?}" \\\n  --endpoint-url "\${AWS_ENDPOINT_URL_S3:?}" \\\n  's3://S3-resource/9007199254740993' .`;
      const get = `{"TableName":"${service}-resource","Key":{"order":{"N":"9007199254740993"}}}`;
      expect(command).toContain(service === 'S3' ? s3 : get);
      expect(command).not.toMatch(/session-1495|cookie|csrf|localhost/i);
      expect(screen.getByRole('link', { name: 'Open Credentials' })).toHaveAttribute('href', '#/credentials');
    }
    await user.click(screen.getByLabelText('Close'));
    expect(screen.getByRole('navigation', { name: 'Data sources' })).toBe(tree);
  }
  for (const [, init] of requests.mock.calls) {
    expect(init.credentials).toBe('same-origin');
    if (init.method === 'POST')
      expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('session-1495');
  }
});

const odd = "it's $(id) `id` \"한글\"\u0085\n!";
const orders = { name: 'orders', partition_key: { name: 'id' }, sort_key: { name: 'at' } };
const key = ['pk', 'sk', 'item'].map((name, i) => ({ name, data_type: '', is_key: i < 2, nullable: false, ordinal: i }));
const read = (service: Service, container_id: string, row: (string | object)[], branchName?: string) => {
  const source = { service, csrf: 'session-1495', branchName };
  const collection = { id: '', name: '', kind: '', container_id };
  const cells = row.map((value) => ({ type: typeof value === 'string' ? 'string' : 'json', value }) as Cell);
  return rowCommand({ source, collection }, key, cells, [orders] as Parameters<typeof rowCommand>[3]);
};

it('runs in a shell with the exact key and branch, and not at all without the whole temporary key', async () => {
  type Run = (file: string, args: string[], options: object) => Record<'stdout' | 'stderr', string>;
  const { spawnSync } = await vi.importActual<{ spawnSync: Run }>('node:child_process');
  const command = read('Table', 'orders', [odd, '1.50', { id: { S: odd }, at: { N: '1.50' } }], 'exp-1')!;
  const script = `curl() { printf '%s\\n' "$@" >&2; /bin/cat; }\n${command}`;
  const names = ['ACCESS_KEY_ID', 'SECRET_ACCESS_KEY', 'SESSION_TOKEN', 'REGION', 'ENDPOINT_URL_DYNAMODB'];
  const env = Object.fromEntries(names.map((name) => ['AWS_' + name, `<${name}>`]));
  const run = (change?: object) => spawnSync('/bin/sh', ['-c', script], { env: { ...env, ...change }, encoding: 'utf8' });
  const { stdout, stderr } = run();
  expect(stdout).toBe('user = "<ACCESS_KEY_ID>:<SECRET_ACCESS_KEY>"\nheader = "X-Amz-Security-Token: <SESSION_TOKEN>"\n');
  expect(stderr).toMatch(/^aws:amz:<REGION>:dynamodb\n[^]*^X-Amz-Target:DynamoDB_20120810.GetItem\n[^]*^<ENDPOINT_URL_DYNAMODB>$/m);
  expect(stderr).not.toMatch(/ACCESS_KEY|SESSION_TOKEN/);
  const Key = { id: { S: odd }, at: { N: '1.50' } };
  expect(JSON.parse(stderr.match(/^{.*}$/m)![0])).toEqual({ TableName: 'orders', BranchName: 'exp-1', Key });
  for (const name of names) {
    const stopped = run({ ['AWS_' + name]: '' });
    expect(stopped.stdout + stopped.stderr).toMatch(new RegExp(`^[^\\n]*AWS_${name}[^\\n]*\\n$`));
  }
});

it('gives no command for a key or a branch that it could not name exactly', () => {
  expect(read('Table', 'orders', [odd, '1', { id: { S: odd } }])).toBeNull();
  expect(read('Table', 'orders', [odd, '1', { id: { S: odd }, at: { N: '2' } }])).toBeNull();
  for (const name of ['a/', 'a/../b', './a', 'a\nb', 'a\x1b[2J']) expect(read('S3', 'b', [name])).toBeNull();
  expect(read('S3', 'b', ['a.txt'], 'exp-1')).toBeNull();
  expect(read('S3', 'b', ["a/..b/it's.txt"], 'main')).toContain("'s3://b/a/..b/it'\\''s.txt' .");
});

it.each([
  ['en', 200, 'There is no command for this row: a command cannot name this key exactly.'],
  ['ko', 200, '명령어로는 이 키를 정확히 가리킬 수 없어 명령어를 제공하지 않습니다.'],
  ['en', 503, /^Could not load Read this item with curl/],
  ['ko', 503, /^curl로 이 항목 읽기/],
] as const)('says in %s why there is no command (tables: %i)', async (locale, status, sentence) => {
  const { user, browse } = mount([], status);
  const grid = await browse('Table');
  setLocale(locale);
  await user.click(grid.getByText('9007199254740993'));
  expect(await screen.findByText(sentence)).toBeVisible();
  expect(screen.queryByText(/AWS_/)).toBeNull();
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
  await user.click(await screen.findByRole('button', { name: 'Show details' }));
  expect(screen.getByRole('link', { name: 'Request ID: r-1495' })).toHaveAttribute(
    'href',
    '#/denials?request_id=r-1495',
  );
});

it('retires a failed page on refresh and keeps a stale row visible until retry succeeds', async () => {
  const { user, browse, requests } = mount();
  await browse('S3');
  requests.mockResolvedValueOnce(Response.json({ error: 'Catalog busy' }, { status: 503 }));
  await user.click(screen.getByText('Refresh'));
  expect(await screen.findByText(/could not be refreshed/)).toBeVisible();
  expect(document.querySelectorAll('[data-notify-id]')).toHaveLength(1);
  expect(screen.getByText('S3-value')).toBeVisible();
  expect(screen.getByText('Next page')).toBeDisabled();
  await user.click(screen.getByText('Refresh'));
  await waitFor(() => expect(screen.queryByText(/could not be refreshed/)).toBeNull());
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
