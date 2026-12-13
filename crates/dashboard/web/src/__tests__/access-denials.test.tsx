import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { ObjectBrowserRows } from '@/components/user/buckets/ObjectBrowserRows';
import { parseUserHashRoute } from '@/lib/userRouting';
import AccessDenialsView from '@/views/user/AccessDenialsView';

const api = vi.fn();
const trace = {
  decision: { deny: 'implicit_deny' },
  deciding_stage: 'final_decision',
  sources: [],
  truncated: false,
};
const record = {
  request_id: 'body-id',
  at_ms: 123,
  principal_arn: 'arn:alice',
  action: 's3:GetObject',
  resource: 'arn:gamja:s3:::docs/file',
  deny_reason: 'implicit_deny',
  trace,
  truncated: false,
};
function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', 'x-amzn-requestid': 'wrong-header' },
  });
}
function open(id = 'body-id') {
  vi.stubGlobal('fetch', api);
  window.history.replaceState(null, '', id ? '#/denials?request_id=' + id : '#/denials');
  render(
    <NotificationProvider>
      <AccessDenialsView csrf="csrf" />
    </NotificationProvider>,
  );
}
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  api.mockReset();
  window.history.replaceState(null, '', '#/');
});

function objects() {
  vi.stubGlobal('fetch', api);
  return render(
    <NotificationProvider>
      <table>
        <tbody>
          <ObjectBrowserRows
            rows={[
              {
                kind: 'object',
                name: 'file',
                obj: { key: 'file', size: 1, version: 'v', modified_unix_seconds: 123 },
              },
            ]}
            emptyMessage="Empty"
            selectedBucket="docs"
            loadingObjects={false}
            objectsError={null}
            locale="en"
            onRetry={vi.fn()}
            onNavigatePrefix={vi.fn()}
            onCopyObject={vi.fn()}
            onPresignObject={vi.fn()}
            onDeleteObject={vi.fn()}
          />
        </tbody>
      </table>
    </NotificationProvider>,
  );
}

it('links the denied object by body ID, suggests only its action and resource, then replays live policy on click', async () => {
  api
    .mockResolvedValueOnce(json({ code: 'AccessDenied', request_id: 'body-id' }, 403))
    .mockResolvedValueOnce(json({}, 404))
    .mockResolvedValueOnce(json({ ...record, is_owner: true }));
  const browser = objects();
  fireEvent.click(screen.getByRole('link', { name: 'Download file' }));
  expect(await screen.findByText(/Request ID: body-id/)).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: 'Access denials' }));
  expect(parseUserHashRoute()).toBe('denials');
  expect(window.location.hash).toBe('#/denials?request_id=body-id');
  browser.unmount();
  render(
    <NotificationProvider>
      <AccessDenialsView csrf="csrf" />
    </NotificationProvider>,
  );
  expect(await screen.findByText(/No statement allows s3:GetObject/)).toBeVisible();
  expect(JSON.parse(screen.getByText(/"Effect"/).textContent!)).toEqual({
    Effect: 'Allow',
    Action: record.action,
    Resource: record.resource,
  });
  expect(api).toHaveBeenCalledTimes(3);
  expect(api.mock.calls[2][0]).toBe('/auth/v1/denials/body-id');
  api.mockResolvedValueOnce(
    json({
      decision: 'allow',
      trace: { ...trace, decision: 'allow' },
      unreproduced: ['resource_tags'],
    }),
  );
  fireEvent.click(screen.getByText('Simulate again'));
  expect(await screen.findByText('Allow')).toBeVisible();
  expect(screen.getByText(/may differ.*resource_tags/)).toBeVisible();
  const [url, options] = api.mock.calls[3];
  expect(url).toBe('/auth/v1/denials/body-id/replay');
  expect(options).toMatchObject({ method: 'POST', headers: { 'X-CSRF-Token': 'csrf' } });
  expect(options.body).toBeUndefined();
});
it('never uses a response header as a denial link', async () => {
  api.mockResolvedValueOnce(json({ code: 'AccessDenied' }, 403));
  objects();
  fireEvent.click(screen.getByRole('link'));
  await screen.findByText(/Download failed/);
  expect(screen.queryByText('Access denials')).toBeNull();
});
it.each([false, undefined])('does not probe replay for is_owner %s', async (is_owner) => {
  api.mockResolvedValueOnce(json({ ...record, is_owner }));
  open();
  await screen.findByText(/No statement allows/);
  expect(screen.queryByText('Simulate again')).toBeNull();
  expect(api).toHaveBeenCalledTimes(1);
});
it('stops retrying a missing denial', async () => {
  vi.useFakeTimers();
  api.mockImplementation(() => Promise.resolve(json({}, 404)));
  open();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(2500);
  });
  expect(screen.getByText(/Denial not found/)).toBeVisible();
  expect(api).toHaveBeenCalledTimes(4);
});
it('keeps simulation failure separate from the original denial', async () => {
  api
    .mockResolvedValueOnce(json({ ...record, is_owner: true }))
    .mockResolvedValueOnce(json({}, 503));
  open();
  fireEvent.click(await screen.findByText('Simulate again'));
  expect(await screen.findByRole('alert')).toHaveTextContent('503');
  expect(screen.getByText('Simulate again')).toBeEnabled();
  expect(screen.getByText(/No statement allows/)).toBeVisible();
});
it('resets the cursor on scope changes and never widens a rejected self query', async () => {
  api
    .mockResolvedValueOnce(json({ items: [record], next_page: 'cursor' }))
    .mockResolvedValueOnce(json({ items: [] }))
    .mockResolvedValueOnce(json({ items: [record] }))
    .mockResolvedValueOnce(json({}, 403));
  open('');
  fireEvent.click(await screen.findByText('Next page'));
  await screen.findByText('No access denials');
  fireEvent.click(screen.getByLabelText('Only my denials'));
  await screen.findByText('body-id');
  fireEvent.click(screen.getByLabelText('Only my denials'));
  await screen.findByRole('alert');
  expect(api.mock.calls.map(([url]) => url.split('?')[1])).toEqual([
    'own_only=true&limit=25',
    'own_only=true&limit=25&page=cursor',
    'own_only=false&limit=25',
    'own_only=true&limit=25',
  ]);
  expect(screen.queryByText('body-id')).toBeNull();
});
it('names explicit denies, highlights failed conditions and never renders hidden statements', async () => {
  const deny = {
    effect: 'Deny',
    sid: 'Private',
    outcome: 'denied',
    action_match: true,
    resource_match: true,
  };
  const failed = {
    ...deny,
    effect: 'Allow',
    sid: 'Read',
    outcome: 'not_matched',
    conditions: [
      {
        operator: 'StringEquals',
        key: 'team',
        expected: ['blue'],
        actual: { value: 'red' },
        result: 'not_matched',
      },
    ],
  };
  const sources = [
    {
      source: 'identity',
      policy_arn: 'hidden',
      hidden: true,
      statements: [{ ...deny, sid: 'secret' }],
    },
    { source: 'identity', policy_arn: 'policy-X', statements: [deny, failed] },
  ];
  api.mockResolvedValueOnce(
    json({
      ...record,
      deny_reason: 'explicit_deny',
      trace: { ...trace, decision: { deny: 'explicit_deny' }, sources },
    }),
  );
  open();
  await screen.findByText(/Explicit deny in identity policy policy-X, statement Sid Private/);
  expect(screen.getByText('Hidden policy')).toBeVisible();
  expect(screen.queryByText(/secret/)).toBeNull();
  expect(screen.getByText('Expected: blue').parentElement).toHaveClass('bg-danger-bg');
  expect(screen.getByText('Actual: red')).toBeVisible();
  expect(screen.queryByText('Copy JSON')).toBeNull();
});
it('identifies the permission boundary without suggesting a grant', async () => {
  const kind = 'permission_boundary';
  api.mockResolvedValueOnce(
    json({
      ...record,
      deny_reason: kind,
      trace: {
        ...trace,
        decision: { deny: kind },
        sources: [{ source: kind, policy_arn: 'boundary-X' }],
      },
    }),
  );
  open();
  await screen.findByText(/Blocked by .*boundary-X/);
  expect(screen.queryByText('Copy JSON')).toBeNull();
});

const miss = { action_match: true, resource_match: false, outcome: 'not_matched' };
const unrelated = { source: 'scp', policy_arn: 'A', statements: [{ ...miss, effect: 'Deny' }] };
const blocking = { source: 'scp', policy_arn: 'B', statements: [{ ...miss, effect: 'Allow' }] };
it.each([
  { name: 'unrelated Deny first', sources: [unrelated, blocking], identified: true },
  { name: 'hidden SCP', sources: [{ ...unrelated, hidden: true }, blocking] },
  { name: 'multiple failed Allows', sources: [{ ...blocking, policy_arn: 'A' }, blocking] },
  { name: 'only a Deny', sources: [unrelated] },
  { name: 'truncated evidence', sources: [blocking], truncated: true },
])(
  'attributes an authoring boundary conservatively with $name',
  async ({ sources, identified, truncated }) => {
    const kind = 'authoring_boundary';
    api.mockResolvedValueOnce(
      json({
        ...record,
        deny_reason: kind,
        trace: {
          ...trace,
          deciding_stage: kind,
          decision: { deny: kind },
          sources,
          truncated: !!truncated,
        },
      }),
    );
    open();
    expect(await screen.findByText(/^Blocked by/)).toHaveTextContent(
      identified ? /^Blocked by SCP B$/ : /^Blocked by an authoring boundary$/,
    );
    expect(screen.queryByText('Copy JSON')).toBeNull();
  },
);
it.each(['file*', 'file?', '${aws:username}'])(
  'withholds pattern grants for %s',
  async (suffix) => {
    api.mockResolvedValueOnce(json({ ...record, resource: record.resource + suffix }));
    open();
    await waitFor(() => expect(screen.getByText(/No statement allows/)).toBeVisible());
    expect(screen.queryByText('Copy JSON')).toBeNull();
  },
);

it('keeps filters scoped to the owner and starts a fresh cursor when submitted', async () => {
  api
    .mockResolvedValueOnce(json({ items: [], next_page: 'old' }))
    .mockResolvedValueOnce(json({ items: [] }))
    .mockResolvedValueOnce(json({ items: [record] }));
  open('');
  fireEvent.click(await screen.findByText('Next page'));
  await screen.findByText('No access denials');
  fireEvent.change(screen.getByLabelText('Principal ARN'), { target: { value: 'arn:alice' } });
  fireEvent.change(screen.getByLabelText('Action'), { target: { value: 's3:GetObject' } });
  fireEvent.change(screen.getByLabelText('Since (local time)'), {
    target: { value: '2026-01-01T09:00' },
  });
  fireEvent.click(screen.getByText('Apply filters'));
  await screen.findByText('body-id');
  expect(
    Object.fromEntries(new URL(api.mock.calls[2][0], window.location.href).searchParams),
  ).toEqual({
    own_only: 'true',
    limit: '25',
    principal_arn: 'arn:alice',
    action: 's3:GetObject',
    since_ms: String(new Date('2026-01-01T09:00').getTime()),
  });
});
it('does not retry or replay a forbidden detail', async () => {
  api.mockResolvedValueOnce(json({}, 403));
  open();
  expect(await screen.findByRole('alert')).toHaveTextContent('403');
  expect(screen.queryByText('Simulate again')).toBeNull();
  expect(api).toHaveBeenCalledTimes(1);
});
