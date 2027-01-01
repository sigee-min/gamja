import { render, screen, within, fireEvent, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, it, expect, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { utcTimestamp } from '@/lib/format';
import DataBrowser from '@/views/user/browser';

afterEach(() => vi.unstubAllGlobals());
const root = '/console/api/user/stack-branches';
const member = { service: 'table', resource: 'orders' };
const stack = {
  name: 'trial',
  stack_id: 'id',
  owner_principal: 'alice',
  as_of_ms: 100,
  state: 'Ready',
  step: 1,
  members: [{ ...member, branch_id: 'stk/id/table/00' }],
};
const key = { service: 'table', table: 'orders', pk: { pk: { S: 'order-7' } } };
const collection = { container_id: 'orders', id: 'Items', name: 'Items', kind: 'items' };
async function mount(
  mode: 'new' | 'conflict' | 'denied' | 'stale' | 'rollback' | 'paged' | 'running',
) {
  let created = mode !== 'new';
  let main = { ...key.pk, status: { S: 'before' } };
  let branch = main;
  let previews = 0;
  let reads = 0;
  const requests = vi.fn(async (url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body ?? '{}'));
    const headers = init.headers as Record<string, string>;
    const inBranch = headers?.['x-gamja-branch'] === 'stk/id/table/00';
    const row = [
      { type: 'string', value: 'order-7' },
      { type: 'json', value: inBranch ? branch : main },
    ];
    if (url === root) {
      if (mode === 'denied') return Response.json({ code: 'AccessDenied' }, { status: 403 });
      if (init.method === 'POST') {
        expect(body).toEqual({ name: 'trial', members: [member], as_of: { kind: 'latest' } });
        created = true;
        return Response.json(stack);
      }
      return Response.json({ items: created ? [stack] : [] });
    }
    if (url === root + '/get?name=trial') {
      if (mode === 'running' && reads++ === 0)
        return Response.json({ ...stack, state: 'Merging', step: 2 });
      if (mode === 'paged')
        return Response.json({
          ...stack,
          members: [...stack.members, { service: 's3', resource: 'docs', branch_id: 's3-id' }],
        });
      return Response.json(stack);
    }
    if (url.endsWith('/diff')) {
      expect(body.DiffBranch[1].detail).toBe(true);
      if (mode === 'paged' && body.DiffBranch[1].member === 1) {
        const { cursor } = body.DiffBranch[1];
        expect([null, 'cut/+=']).toContain(cursor);
        return Response.json({
          member: { branch_id: 's3-id' },
          page: {
            entries: [
              {
                key: { service: 's3', bucket: 'docs', key: cursor ? 'b.txt' : 'a.txt' },
                change: 'added',
                branch_etag: 'etag-a',
              },
            ],
            next_cursor: cursor ? null : 'cut/+=',
          },
          details: [{ main: 'Absent', base: 'Absent', branch: { S3Bytes: 9 } }],
        });
      }
      return Response.json({
        member: stack.members[0],
        page: { entries: [{ change: 'modified', key }] },
        details: [{ base: 'Unavailable', main: { Table: main }, branch: { Table: branch } }],
      });
    }
    if (url.endsWith('/preview')) {
      previews++;
      if (mode === 'stale' && previews === 1) return Response.json('StaleCut', { status: 409 });
      const conflict = mode === 'conflict';
      return Response.json({
        stack_id: 'id',
        eligible: !conflict,
        conflict_count: conflict ? 1 : 0,
        strategy: body.PreviewBranch[1].Merge?.strategy ?? 'fail_on_conflict',
        conflicts: conflict ? [{ ...member, count: 1, keys: [key] }] : [],
      });
    }
    if (url.endsWith('/merge')) return Response.json(stack);
    if (url.endsWith('/fork')) {
      expect(body.CreateBranchFromPoint).toEqual({
        members: [member],
        request: { destination: 'trial', point: 'yesterday', stack_id: 'snapshot' },
      });
      return Response.json(stack);
    }
    if (url.endsWith('/promote')) {
      main = branch;
      return Response.json(null);
    }
    if (url.endsWith('/points'))
      return Response.json({ items: [{ name: 'yesterday', as_of_ms: 100, stack_id: 'snapshot' }] });
    if (url.endsWith('/rollback')) {
      expect(body.RollbackBranch.request).toEqual({ RestorePoint: 'yesterday' });
      return Response.json({ safety_stack: 'pre-rollback-1' });
    }
    if (url.endsWith('/items/put')) {
      expect(inBranch).toBe(true);
      branch = body.item;
      return Response.json({});
    }
    if (url.endsWith('/user/tables'))
      return Response.json({ tables: [{ name: 'orders', partition_key: { name: 'pk' } }] });
    if (url.endsWith('/tables?browser=table'))
      return Response.json({ containers: [{ name: 'orders', id: 'orders', kind: 'table' }] });
    if (body.operation === 'collections') return Response.json({ collections: [collection] });
    if (body.operation === 'page')
      return Response.json({
        schema: {
          collection,
          fields: [{ name: 'pk', is_key: true }, { name: 'item' }],
          paging_supported: true,
        },
        rows: [row],
      });
    if (body.operation === 'item') return Response.json({ item: row });
    throw Error(url);
  });
  vi.stubGlobal('fetch', requests);
  const user = userEvent.setup();
  const page = (stacks: boolean) => (
    <DataBrowser locale="en" csrf="session" bucket={null} table={null} stacks={stacks} />
  );
  const { rerender } = render(page(true), { wrapper: NotificationProvider });
  const click = async (name: string) => user.click(await screen.findByRole('button', { name }));
  if (created && mode !== 'denied') await click('trial');
  const select = async (name: string, option: string | RegExp) => {
    await user.click(await screen.findByRole('combobox', { name }));
    await user.click(await screen.findByRole('option', { name: option }));
  };
  return { user, click, requests, select, openBrowser: () => rerender(page(false)) };
}
it('creates a stack, edits its table in the grid, previews, promotes and reads main', async () => {
  const { user, click, requests, openBrowser } = await mount('new');
  await click('Create branch');
  await user.type(screen.getByLabelText('Branch name'), 'trial');
  await click('Table');
  await user.click(await screen.findByLabelText('orders'));
  await click('Create branch');
  await click('Browse branch data');
  await click('order-7');
  const editor = await screen.findByLabelText(/Item in this branch/);
  await click('Copy command');
  expect(await navigator.clipboard.readText()).toContain('"BranchName":"stk/id/table/00"');
  fireEvent.change(editor, {
    target: { value: JSON.stringify({ ...key.pk, status: { S: 'after' } }) },
  });
  await click('Save to branch');
  await click('View changes');
  const diff = within(await screen.findByRole('table', { name: 'Changes' }));
  expect(diff.getByText(/after/)).toBeVisible();
  expect(diff.getByText(/before/)).toBeVisible();
  await click('Promote');
  expect(await screen.findByText(/No conflicts/)).toBeVisible();
  expect(requests.mock.calls.some(([url]) => url.endsWith('/promote'))).toBe(false);
  await click('Promote to main');
  await screen.findByRole('group', { name: 'Promote: done' });
  openBrowser();
  await click('Table');
  await click('orders');
  await click('Items');
  expect(await screen.findByText(/after/)).toBeVisible();
});
it('blocks default promotion and lists the conflicting key', async () => {
  const { click, requests } = await mount('conflict');
  await click('Promote');
  const modal = await screen.findByRole('dialog');
  const dialog = within(modal);
  expect(modal).toHaveAccessibleName(/trial/);
  expect(modal).toHaveAccessibleDescription(/main/);
  expect(dialog.getByRole('button', { name: 'Cancel' })).toHaveFocus();
  expect(await dialog.findByText(/order-7/)).toBeVisible();
  expect(dialog.getByRole('button', { name: 'Promote to main' })).toBeDisabled();
  expect(requests.mock.calls.some(([url]) => url.endsWith('/promote'))).toBe(false);
  await click('Cancel');
  await waitFor(() => expect(screen.getByRole('button', { name: 'Promote' })).toHaveFocus());
});
it('requires a fresh preview after a stale cut', async () => {
  const { click } = await mount('stale');
  await click('Promote');
  expect(await screen.findByRole('group', { name: 'Promote: refused' })).toHaveTextContent('trial · Preview');
  expect(screen.queryByRole('dialog')).toBeNull();
  await click('Promote');
  expect(await screen.findByText(/No conflicts/)).toBeVisible();
  expect(screen.getByText('Promote to main')).toBeEnabled();
});
it('distinguishes denied listing from an empty workspace', async () => {
  await mount('denied');
  expect(await screen.findByRole('group', { name: 'No access to Branches' })).toBeVisible();
  expect(screen.queryByText(/No branches/)).toBeNull();
});
it('confirms the chosen restore point and exposes the safety stack', async () => {
  const { click, select } = await mount('rollback');
  await click('Roll back main');
  await select('Restore point', /^yesterday/);
  await click('Roll back main to yesterday');
  expect(
    await screen.findByRole('link', { name: 'Open safety branch pre-rollback-1' }),
  ).toHaveAttribute('href', '#/branches?stack=pre-rollback-1');
});

it('binds fork to the restore point identity and exact resources', async () => {
  const { user, click, select } = await mount('new');
  await click('Create branch');
  await user.type(screen.getByLabelText('Branch name'), 'trial');
  await click('Table');
  await user.click(await screen.findByLabelText('orders'));
  await select('Data from', 'A time');
  fireEvent.change(screen.getByLabelText('Local time'), { target: { value: '2026-01-01T09:00' } });
  expect(screen.getByLabelText('Local time')).toHaveAccessibleDescription(
    utcTimestamp(Date.parse('2026-01-01T09:00')),
  );
  await select('Data from', 'A restore point');
  await select('Restore point', /^yesterday/);
  await click('Create branch');
  expect(await screen.findByText('Browse branch data')).toBeVisible();
});
it('previews each merge strategy and submits the exact previewed request', async () => {
  const { select, click, requests } = await mount('rollback');
  await click('Merge');
  await screen.findByText(/No conflicts/);
  await select('If both sides changed', 'Keep main');
  await screen.findByText(/No conflicts · Keep main/);
  await click('Merge into main');
  await screen.findByRole('group', { name: 'Merge: done' });
  const payloads = requests.mock.calls
    .filter(([url]) => url.endsWith('/preview') || url.endsWith('/merge'))
    .map(([, init]) => JSON.parse(String(init.body)));
  expect(payloads).toHaveLength(3);
  expect(payloads[2].MergeBranch).toEqual([
    payloads[1].PreviewBranch[0],
    payloads[1].PreviewBranch[1].Merge,
  ]);
});

it('closes on a refused merge and starts the next one with a new check', async () => {
  const { click, requests } = await mount('rollback');
  await click('Merge');
  await screen.findByText(/No conflicts/);
  requests.mockResolvedValueOnce(Response.json('StaleCut', { status: 409 }));
  await click('Merge into main');
  expect(await screen.findByRole('group', { name: 'Merge: refused' })).toHaveTextContent('trial');
  expect(screen.queryByRole('dialog')).toBeNull();
  await click('Merge');
  await screen.findByText(/No conflicts/);
  expect(screen.getByText('Merge into main')).toBeEnabled();
});

it('uses member-scoped opaque cursors, metadata and page filters', async () => {
  const { select, click } = await mount('paged');
  await select('Resource', 'S3 / docs');
  expect(await screen.findByText('a.txt')).toBeVisible();
  expect(screen.getByText('9 B')).toBeVisible();
  expect(screen.getByText('ETag etag-a')).toBeVisible();
  expect(screen.queryByText('No change of this kind on this page.')).toBeNull();
  await select('Filter changes', 'Deleted');
  expect(screen.getByText('No change of this kind on this page.')).toBeVisible();
  expect(screen.queryByText('a.txt')).toBeNull();
  await select('Filter changes', 'Added');
  await click('Next page');
  expect(await screen.findByText('b.txt')).toBeVisible();
});
it('refreshes an active saga with GetBranch before enabling actions', async () => {
  await mount('running');
  expect(await screen.findByText(/Merging · Step 2/)).toBeVisible();
  expect(screen.queryByText('Promote')).toBeNull();
  expect(await screen.findByText('Promote', {}, { timeout: 3500 })).toBeVisible();
});
