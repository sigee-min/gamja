import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { setLocale, t } from '@/lib/i18n';
import type { HookConfig, HookDlqEntry, Locale } from '@/lib/types';
import { AutomationView } from '@/views/admin/AutomationView';
import { HooksCard, type FailedDeliveries } from '@/views/admin/automation/HooksCard';
import { CredentialsView } from '@/views/user/CredentialsView';
import { UserWebhooksView } from '@/views/user/UserWebhooksView';
import { createDeferred } from './deferred';
import { ADMIN_SESSION, FULL_CLUSTER_SNAPSHOT, LIVE_SYNC, USER_SESSION } from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const mocked = [
    'getHooks', 'testHook', 'upsertHook', 'deleteHook', 'getHookDlq', 'getOutboxEvents', 'subscribeOutboxStream',
    'getUserWebhooks', 'testUserWebhook', 'upsertUserWebhook', 'deleteUserWebhook', 'getUserWebhookDlq', 'replayUserWebhookDlq',
    'getUserUsage', 'getUserEndpoints', 'issueUserStsCredentials',
  ];
  return { ...(await importOriginal<object>()), ...Object.fromEntries(mocked.map((name) => [name, vi.fn()])) };
});

afterEach(() => setLocale('en'));
function wrap(ui: React.ReactNode) {
  return render(ui, {
    wrapper: ({ children }) => (
      <TooltipProvider>
        <NotificationProvider>{children}</NotificationProvider>
      </TooltipProvider>
    ),
  });
}

const NO_FAILURES = { status: 'ready', data: { entries: [] } } as unknown as FailedDeliveries;

function makeHook(id: string, name: string, enabled = true): HookConfig {
  return {
    id,
    name,
    preset: 'webhook',
    url: `https://hooks.example.com/${id}`,
    enabled,
    dedup_window_secs: 30,
    filter: { event_types: ['object.created'], min_severity: 'info', subjects: [] },
  };
}

describe('UserWebhooksView interactive flows, DLQ pagination, and error handling', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserWebhooks).mockResolvedValue({ hooks: [] });
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({ entries: [] });
  });

  it('toggles hook enabled state, runs test with ok/warning feedback, and deletes hook', async () => {
    const user = userEvent.setup();
    const hook = makeHook('hook-1', 'Ingest Hook', true);
    vi.mocked(api.getUserWebhooks)
      .mockResolvedValueOnce({ hooks: [hook] })
      .mockResolvedValueOnce({ hooks: [{ ...hook, enabled: false }] })
      .mockResolvedValueOnce({ hooks: [{ ...hook, enabled: false }] })
      .mockResolvedValueOnce({ hooks: [] });
    vi.mocked(api.upsertUserWebhook)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce({ ...hook, enabled: false });
    vi.mocked(api.testUserWebhook)
      .mockResolvedValueOnce({ ok: true })
      .mockResolvedValueOnce({ ok: false });
    vi.mocked(api.deleteUserWebhook).mockResolvedValueOnce({ ok: true });

    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    expect(await screen.findByText('Ingest Hook')).toBeInTheDocument();

    // First toggle fails
    const toggle = screen.getByRole('switch', { name: 'Toggle Ingest Hook' });
    await user.click(toggle);
    expect(await screen.findByRole('group', { name: 'Turn off webhook: failed' })).toHaveTextContent('Ingest Hook');

    // Second toggle succeeds and updates switch state
    await user.click(toggle);
    expect(await screen.findByRole('group', { name: 'Turn off webhook: done' })).toHaveTextContent('Ingest Hook');
    expect(toggle).toHaveAttribute('data-state', 'unchecked');

    // Test delivery: ok true then ok false
    await user.click(screen.getByRole('button', { name: 'Test' }));
    expect(await screen.findByRole('group', { name: 'Send a test: done' })).toHaveTextContent('Ingest Hook');

    await user.click(screen.getByRole('button', { name: 'Test' }));
    expect(await screen.findByRole('group', { name: 'Send a test: failed' })).toHaveTextContent('Ingest Hook');

    // Delete hook
    const more = await screen.findByRole('button', { name: 'More actions: Ingest Hook' });
    await user.click(more);
    await user.click(await screen.findByRole('menuitem', { name: 'Delete Ingest Hook' }));
    await user.keyboard('{Escape}');
    await waitFor(() => expect(more).toHaveFocus());
    expect(api.deleteUserWebhook).not.toHaveBeenCalled();
    await user.click(more);
    await user.click(await screen.findByRole('menuitem', { name: 'Delete Ingest Hook' }));
    await user.dblClick(screen.getByRole('button', { name: 'Delete webhook' }));
    await waitFor(() => expect(screen.getByRole('tabpanel')).toHaveFocus());
    expect(api.deleteUserWebhook).toHaveBeenCalledExactlyOnceWith('hook-1', 'csrf-user');
    expect(await screen.findByRole('group', { name: 'Delete webhook: done' })).toHaveTextContent('Ingest Hook');
  });

  it('paginates DLQ entries and aggregates mixed success/failure counts on Replay All', async () => {
    const user = userEvent.setup();
    const entries: HookDlqEntry[] = Array.from({ length: 6 }, (_, i) => ({
      incarnation: 1,
      entry_id: `dlq-${i + 1}`,
      hook_id: 'hook-1',
      attempts: i + 1,
      last_error: 'connection refused',
      event: { type: 'object.created' },
    }));
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({ entries });
    vi.mocked(api.replayUserWebhookDlq).mockImplementation(async (entryId) => {
      if (entryId === 'dlq-2' || entryId === 'dlq-5') {
        throw new api.ApiError(502);
      }
      return { ok: true };
    });

    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    await user.click(screen.getByRole('tab', { name: 'Failed deliveries' }));
    expect(await screen.findByText('dlq-1')).toBeInTheDocument();
    expect(screen.queryByText('dlq-6')).not.toBeInTheDocument();

    // Navigate to page 2
    const dlqNav = screen.getByRole('navigation', { name: 'User webhook DLQ pagination' });
    await user.click(within(dlqNav).getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('dlq-6')).toBeInTheDocument();

    // Replay All iterates all 6 entries: 4 ok, 2 failed
    await user.click(screen.getByRole('button', { name: 'Replay All' }));
    expect(await screen.findByRole('group', { name: 'Replay finished: 4 succeeded, 2 failed.' })).toBeInTheDocument();
    expect(api.replayUserWebhookDlq).toHaveBeenCalledTimes(6);
  });

  it('treats 404 as authoritative empty and renders persistent inline error with retry on 500', async () => {
    const user = userEvent.setup();
    vi.mocked(api.getUserWebhooks).mockRejectedValueOnce(new api.ApiError(404));
    const { unmount } = wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    expect(await screen.findByText('No resource webhooks configured.')).toBeInTheDocument();
    expect(document.querySelector('[data-notify-id]')).toBeNull();
    unmount();

    vi.mocked(api.getUserWebhooks)
      .mockRejectedValueOnce(new api.ApiError(500))
      .mockResolvedValueOnce({ hooks: [makeHook('hook-recovered', 'Recovered Hook')] });
    wrap(<UserWebhooksView csrfToken="csrf-user" locale="en" />);

    expect(await screen.findByRole('group', { name: 'Could not load Webhooks & CDC' })).toBeInTheDocument();
    expect(screen.queryByText('No resource webhooks configured.')).not.toBeInTheDocument();
    expect(screen.queryByText('Failed to load webhooks.')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('Recovered Hook')).toBeInTheDocument();
  });
});

// Every control of a form in its order: label, then value, native label and constraints, then hint.
const FORMS = {
  admin: {
    texts: ['add_hook', 'add_hook_desc', 'save_hook'].map((key) => `deliverySecurity.${key}`),
    upsert: api.upsertHook,
    controls: [
      ['deliverySecurity.hook_name', '|label|type=text|required=|maxlength=128|placeholder=Ops alerts'],
      ['deliverySecurity.hook_id', '|label|type=text|required=|maxlength=128|placeholder=ops-alerts'],
      ['deliverySecurity.receiver', 'Webhook (HMAC)'],
      ['hooks.destination_url', '|label|type=url|required=|maxlength=2048|placeholder=https://hooks.example.com/services/...'],
      ['deliverySecurity.hook_secret', '|label|type=password|maxlength=1024|autocomplete=new-password', 'deliverySecurity.hook_secret_hint'],
      ['deliverySecurity.sends', 'deliverySecurity.sends_warning'],
      ['deliverySecurity.hook_events', '|label|type=text|placeholder=io.gamja.node.fenced, io.gamja.scrub.mismatch', 'deliverySecurity.hook_events_hint'],
      ['deliverySecurity.hook_dedup', '60|label|type=number|min=0|max=86400', 'deliverySecurity.hook_dedup_hint'],
      ['deliverySecurity.hook_on', 'true'],
    ],
    options: ['Webhook (HMAC)', 'Slack', 'Discord', 'Teams', 'PagerDuty', 'Opsgenie'],
    saved: { dedup_window_secs: 60, filter: { event_types: ['io.a', 'io.b'], min_severity: 'warning', subjects: [] } },
    kept: '',
  },
  user: {
    texts: ['add_title', 'add_desc', 'save'].map((key) => `webhooks.${key}`),
    upsert: api.upsertUserWebhook,
    controls: [
      ['webhooks.field_id', '|label|type=text|required=|placeholder=rag-ingest-hook'],
      ['webhooks.field_name', '|label|type=text|required=|placeholder=RAG Pipeline Trigger'],
      ['webhooks.field_preset', 'webhooks.preset_webhook|label'],
      ['webhooks.field_url', '|label|type=url|required=|placeholder=https://hooks.example.com/events'],
      ['object.created', 'true'],
      ['object.deleted', 'true'],
      ['table.item.*', 'false'],
      ['registry.image.pushed', 'false'],
      ['webhooks.field_filter', 'object.created, object.deleted|label|type=text|placeholder=object.created, table.item.*'],
      ['webhooks.field_dedup', '30|label|type=number|min=0|max=86400'],
      ['webhooks.enabled', 'true|label'],
      ['webhooks.field_secret', '|label|type=password|autocomplete=new-password|placeholder=webhooks.secret_ph'],
    ],
    options: ['webhooks.preset_webhook', 'Slack', 'Discord'],
    saved: { dedup_window_secs: 30, filter: { event_types: ['object.created', 'table.item.*'], min_severity: 'info', subjects: [] } },
    kept: 'object.created, table.item.*',
  },
} as const;
const CONSTRAINTS = ['type', 'required', 'min', 'max', 'maxlength', 'autocomplete', 'placeholder'];

describe.each(['admin', 'user'] as const)('%s webhook creation', (role) => {
  const { texts: [title, desc, save], upsert, controls, options, saved, kept } = FORMS[role];
  const user = userEvent.setup();
  const both = (locale: Locale) => (
    <>
      <div data-testid="admin">
        <HooksCard hooks={[makeHook('taken', 'Taken')]} failed={NO_FAILURES} csrfToken="csrf" onHooksChange={vi.fn()} onReload={vi.fn()} />
      </div>
      <div data-testid="user"><UserWebhooksView csrfToken="csrf" locale={locale} /></div>
    </>
  );
  const open = async (of: string = role, locale: Locale = 'en') => {
    const name = t('webhooks.add', undefined, locale);
    await user.click(await within(screen.getByTestId(of)).findByRole('button', { name }));
    return screen.findByRole('dialog');
  };
  const button = (key: string) => screen.getByRole('button', { name: t(key) });
  const field = (key: string) => screen.getByLabelText<HTMLInputElement>(t(key), { selector: 'input' });
  const [NAME, ID, URL, SECRET, EVENTS] = role === 'admin'
    ? [0, 1, 3, 4, 6].map((i) => controls[i][0])
    : [1, 0, 3, 11, 8].map((i) => controls[i][0]);
  const values = () => [ID, NAME, URL, SECRET, EVENTS].map((key) => field(key).value);

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getUserWebhooks).mockResolvedValue({ hooks: [] });
    vi.mocked(api.getUserWebhookDlq).mockResolvedValue({ entries: [] });
  });
  afterEach(() => {
    cleanup();
    document.body.style.pointerEvents = ''; // Layers still open at the end leave the page locked.
  });

  it.each(['en', 'ko'] as const)('opens in %s with its own controls, defaults and constraints', async (locale) => {
    setLocale(locale);
    wrap(both(locale));
    const sheet = await open(role, locale);
    expect(sheet).toHaveAccessibleName(t(title));
    expect(sheet).toHaveAccessibleDescription(t(desc));
    if (role === 'user') expect(within(sheet).getByRole('group')).toHaveAccessibleName(t('webhooks.field_filter'));
    const shown = [...sheet.querySelectorAll<HTMLInputElement>('form :is(input, button):not([aria-hidden])')];
    for (const [i, [label, state, hint]] of (controls as readonly (readonly string[])[]).entries()) {
      const [value, ...rules] = state.split('|').map((part) => part.replace(/(webhooks|deliverySecurity)\.\w+/, (key) => t(key)));
      const { labels } = shown[i];
      expect(shown[i]).toHaveAccessibleName(t(label));
      expect(shown[i]).toHaveAccessibleDescription(hint ? t(hint) : '');
      expect([
        shown[i].ariaPressed ?? shown[i].ariaChecked ?? (shown[i].value || shown[i].textContent),
        ...(labels?.length ? ['label'] : []),
        ...CONSTRAINTS.filter((name) => name !== 'type' || shown[i].matches('input')).flatMap((name) => shown[i].getAttribute(name) === null ? [] : `${name}=${shown[i].getAttribute(name)}`),
      ]).toEqual([value, ...rules]);
    }
    expect(shown.slice(controls.length).map((el) => el.textContent)).toEqual([t('op.cancel'), t(save)]);
    await user.click(within(sheet).getAllByRole('combobox')[0]);
    expect(screen.getAllByRole('option').map((el) => el.textContent)).toEqual(options.map((key) => t(key)));
  });

  it('keeps the draft until a save succeeds, then clears it, and shares no secret', async () => {
    const answer = createDeferred<HookConfig>();
    vi.mocked(upsert).mockRejectedValueOnce(new api.ApiError(400)).mockReturnValueOnce(answer.promise);
    const { unmount } = wrap(both('en'));
    const sheet = await open();
    await user.click(button(save));
    const draft = ['taken', 'Mine', 'https://x.test/h', 's3cret', role === 'admin' ? 'io.a, io.b' : kept];
    for (const [i, key] of [ID, NAME, URL, SECRET].entries()) await user.type(field(key), draft[i]);
    expect(within(sheet).queryAllByRole('alert')).toHaveLength(role === 'admin' ? 1 : 0);
    if (role === 'admin') await user.type(field(EVENTS), draft[4]);
    else for (const name of ['object.deleted', 'table.item.*']) await user.click(button(name));
    await user.click(within(sheet).getAllByRole('combobox')[0]);
    await user.click(screen.getByRole('option', { name: 'Slack' }));
    await user.click(within(sheet).getByRole('switch'));
    expect(upsert).not.toHaveBeenCalled();

    await user.click(button(save));
    await screen.findByRole('group', { name: `${t(save)}: refused` });
    expect(values()).toEqual(draft);
    await user.click(button(save));
    expect(button(save)).toBeDisabled();
    expect(button('op.cancel').matches(':disabled')).toBe(role === 'admin');
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).toBeNull();
    await open();
    expect(button(save)).toBeDisabled();
    expect(values()).toEqual(draft);

    answer.resolve(makeHook('taken', 'Mine'));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const [id, name, url, secret] = draft;
    const sent = [{ id, name, url, secret, preset: 'slack', enabled: false, ...saved }, 'csrf'];
    expect(vi.mocked(upsert).mock.calls).toEqual([sent, sent]);
    expect(role === 'admin' ? api.upsertUserWebhook : api.upsertHook).not.toHaveBeenCalled();
    await open();
    expect(values()).toEqual(['', '', '', '', kept]);
    expect(screen.getAllByRole('combobox')[0]).toHaveTextContent('Slack');
    expect(screen.getByRole('switch')).not.toBeChecked();

    await user.type(field(SECRET), 's3cret');
    await user.click(button('op.cancel'));
    const other = await open(role === 'admin' ? 'user' : 'admin');
    expect(other.querySelector('input[type=password]')).toHaveValue('');
    await user.keyboard('{Escape}');
    await open();
    expect(field(SECRET)).toHaveValue('s3cret');
    expect(JSON.stringify([{ ...localStorage }, { ...sessionStorage }])).not.toContain('s3cret');
    unmount();
    wrap(both('en'));
    await open();
    expect(field(SECRET)).toHaveValue('');
  });
});

it.each(['admin', 'user'] as const)('holds each %s webhook by itself from the first click to the end of its reload', async (role) => {
  const calls = {
    admin: [api.getHooks, api.testHook, api.upsertHook, api.deleteHook],
    user: [api.getUserWebhooks, api.testUserWebhook, api.upsertUserWebhook, api.deleteUserWebhook],
  } as const;
  const [list, test, upsert, remove] = calls[role].map((call) => vi.mocked(call as (id?: string) => Promise<unknown>));
  const user = userEvent.setup();
  const row = (id: string) => within(screen.getByText(id).closest('tr')!);
  const tester = (id: string) => row(id).getByRole('button', { name: /^Test/, hidden: true });
  const confirm = () => screen.getByRole('button', { name: 'Delete webhook' });
  const click = (...controls: HTMLElement[]) => act(async () => controls.forEach((control) => control.click()));
  const ask = async () => {
    await user.click(row('one').getByRole('button', { name: 'More actions: One' }));
    await user.click(screen.getByRole('menuitem', { name: 'Delete One' }));
  };
  const [One, Two] = [makeHook('one', 'One'), makeHook('two', 'Two')];
  const answers = Array.from({ length: 5 }, () => createDeferred<unknown>());
  const arrives = (i: number) => act(async () => answers[i].resolve({ ok: true }));
  const reload = createDeferred<unknown>();
  vi.clearAllMocks();
  for (const load of [api.getHookDlq, api.getUserWebhookDlq]) vi.mocked(load).mockResolvedValue({ entries: [] });
  vi.mocked(api.getOutboxEvents).mockResolvedValue({ events: [] });
  list.mockReset().mockResolvedValueOnce({ hooks: [One, Two] });
  answers.forEach(({ promise }) => test.mockReturnValueOnce(promise));
  const shared = { csrfToken: 'csrf', telemetry: null, telemetrySync: LIVE_SYNC, snapshot: FULL_CLUSTER_SNAPSHOT };
  const unused = { onOpenDetail: vi.fn(), onTriggerAdminOp: vi.fn(), onRefresh: vi.fn(), onNavigate: vi.fn() };
  wrap(role === 'user' ? <UserWebhooksView csrfToken="csrf" locale="en" /> : <AutomationView page="automation" {...shared} {...unused} />);
  await screen.findByText('One');

  await ask();
  await click(tester('one'), tester('one'), confirm(), row('one').getByRole('switch', { hidden: true }));
  await click(tester('two'));
  await click(tester('one'));
  expect(test.mock.calls).toEqual([['one', 'csrf'], ['two', 'csrf']]);
  for (const id of ['one', 'two']) expect(row(id).getByRole('switch')).toBeDisabled();

  list.mockReturnValueOnce(reload.promise);
  await arrives(1);
  expect(tester('two')).toBeDisabled();
  await act(async () => reload.resolve({ hooks: [Two] })); // Drops the row that still waits.
  expect(tester('two')).toBeEnabled();
  list.mockResolvedValueOnce({ hooks: [{ ...One, name: 'Renamed' }, Two] });
  await click(tester('two'));
  await arrives(2);
  expect(tester('one')).toBeDisabled();
  await act(async () => answers[0].reject(new api.ApiError(500)));
  expect(tester('one')).toBeEnabled();

  list.mockResolvedValueOnce({ hooks: [One, Two] }).mockRejectedValueOnce(new api.ApiError(500));
  await click(tester('one'));
  await arrives(3);
  await ask();
  await click(tester('one'));
  expect(confirm()).toBeDisabled();
  await arrives(4);
  for (const call of [upsert, remove]) expect(call).not.toHaveBeenCalled();
  await click(confirm());
  expect(remove).toHaveBeenCalledExactlyOnceWith('one', 'csrf');
  for (const call of calls[role === 'admin' ? 'user' : 'admin']) expect(call).not.toHaveBeenCalled();
});

it('frees an admin webhook when its reload rejects', async () => {
  const onReload = vi.fn().mockRejectedValue(new api.ApiError(500));
  vi.mocked(api.testHook).mockReset().mockResolvedValue({ ok: true });
  wrap(<HooksCard hooks={[makeHook('one', 'One')]} failed={NO_FAILURES} csrfToken="csrf" onHooksChange={vi.fn()} onReload={onReload} />);
  await act(async () => screen.getByRole('button', { name: 'Test One' }).click());
  expect(onReload).toHaveBeenCalledOnce();
  expect(screen.getByRole('button', { name: 'Test One' })).toBeEnabled();
});

it.each(['en', 'ko'] as const)('pages webhooks in %s with the same buttons through moves, a new page size and a shrinking list', async (locale) => {
  setLocale(locale);
  const names = locale === 'en' ? ['First page', 'Previous page', 'Next page', 'Last page'] : ['첫 페이지', '이전 페이지', '다음 페이지', '마지막 페이지'];
  const card = (count: number) => <HooksCard hooks={Array.from({ length: count }, (_, i) => makeHook(`h${i}`, 'Hook'))} failed={NO_FAILURES} csrfToken="csrf" onHooksChange={vi.fn()} onReload={vi.fn()} />;
  const { rerender } = wrap(card(12));
  const nav = screen.getByRole('navigation', { name: t('deliverySecurity.hooks_pagination') });
  const buttons = within(nav).getAllByRole<HTMLButtonElement>('button');
  const expectPage = (page: number, pages: number, range: string) => {
    expect(buttons.map((button) => [button.ariaLabel, button.disabled])).toEqual(names.map((name, i) => [name, page === (i < 2 ? 1 : pages)]));
    expect(nav).toHaveTextContent(new RegExp(`^${range}\\D.*${locale === 'en' ? `Page ${page} of ${pages}` : `${page} / ${pages} 페이지`}$`));
  };
  for (const [button, page, range] of [[0, 1, '1-5 / 12'], [2, 2, '6-10 / 12'], [3, 3, '11-12 / 12'], [1, 2, '6-10 / 12'], [3, 3, '11-12 / 12'], [0, 1, '1-5 / 12'], [3, 3, '11-12 / 12']] as const) {
    await userEvent.click(buttons[button]);
    expectPage(page, 3, range);
  }
  await userEvent.click(within(nav).getByRole('combobox'));
  await userEvent.click(screen.getByRole('option', { name: '10' }));
  expectPage(1, 2, '1-10 / 12');
  await userEvent.click(buttons[3]);
  rerender(card(6));
  expectPage(1, 1, '1-6 / 6');
  rerender(card(5));
  expect(nav).not.toBeInTheDocument();
});

describe('CredentialsView STS options, error paths, and usage pagination', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
    vi.mocked(api.getUserEndpoints).mockReset().mockResolvedValue({
      s3: 'https://s3.gamja.local',
      table: 'https://table.gamja.local',
    });
  });

  it('issues scoped STS credentials with custom duration/session name, copies env snippet, and handles 403 error', async () => {
    const user = userEvent.setup();
    const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.issueUserStsCredentials)
      .mockRejectedValueOnce(new api.ApiError(403))
      .mockResolvedValueOnce({
        access_key_id: 'GJAS9999',
        secret_access_key: 'secret-9999',
        session_token: 'token-9999',
        expiration: 1_900_000_000,
        scope: 's3',
      });

    wrap(<CredentialsView session={USER_SESSION} locale="en" />);

    await user.click(await screen.findByRole('combobox', { name: 'Access' }));
    await user.click(await screen.findByRole('option', { name: 'S3 only' }));

    await user.click(screen.getByRole('combobox', { name: 'Valid for' }));
    await user.click(await screen.findByRole('option', { name: '15 minutes' }));

    await user.type(
      screen.getByPlaceholderText('ci-runner'),
      'ci-runner',
    );

    // First attempt is refused
    await user.click(screen.getByRole('button', { name: 'Create key' }));
    expect(await screen.findByRole('group', { name: 'Create key: refused' })).toBeInTheDocument();

    // Retry succeeds with exact payload
    await user.click(screen.getByRole('button', { name: 'Create key' }));
    await waitFor(() =>
      expect(api.issueUserStsCredentials).toHaveBeenLastCalledWith(
        { scope: 's3', duration_secs: 900, role_session_name: 'ci-runner' },
        'csrf-user-token',
      ),
    );
    expect(await screen.findByText(/GJAS9999/)).toBeInTheDocument();
    expect(
      screen.getByText(/works until 2030-03-17 17:46:40 UTC; signing out does not end it earlier/),
    ).toBeVisible();
    expect(screen.queryByRole('button', { name: /Revoke/ })).toBeNull();
    expect(screen.queryByText(/CSRF_TOKEN|CONSOLE_COOKIE/)).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Copy variables' }));
    expect(writeTextSpy).toHaveBeenCalledWith(
      expect.stringContaining('export AWS_ACCESS_KEY_ID="GJAS9999"'),
    );
    expect(await screen.findByText('Copied')).toBeInTheDocument();
    expect(document.querySelector('section[aria-live]')).not.toHaveTextContent('9999');
  });

  it.each([
    // Services that the key can try with both addresses, the S3 address alone, the table address alone.
    ['en', 'all', ['S3', 'DYNAMODB'], ['S3'], ['DYNAMODB']],
    ['ko', 'all', ['S3', 'DYNAMODB'], ['S3'], ['DYNAMODB']],
    ['en', 's3', ['S3'], ['S3'], []],
    ['ko', 's3', ['S3'], ['S3'], []],
    ['en', 'dynamodb', ['DYNAMODB'], [], ['DYNAMODB']],
    ['ko', 'dynamodb', ['DYNAMODB'], [], ['DYNAMODB']],
  ] as const)('in %s tries only what a %s key can reach', async (locale, scope, both, s3Only, tableOnly) => {
    type Run = (file: string, args: string[], options: object) => { stdout: string };
    const { spawnSync } = await vi.importActual<{ spawnSync: Run }>('node:child_process');
    const sent = (script: string) =>
      spawnSync('/bin/sh', ['-c', `aws() { echo "$@"; }\n${script}`], { env: {}, encoding: 'utf8' }).stdout;
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText');
    const url = { S3: 'https://s3.gamja.local', DYNAMODB: 'https://table.gamja.local' };
    const check = { S3: 'aws s3 ls', DYNAMODB: 'aws dynamodb list-tables' };
    const named = (key: string) => screen.queryByRole('button', { name: t(key, undefined, locale) })!;
    const copied = async (key: string) => {
      await user.click(named(key));
      return writeText.mock.lastCall![0];
    };
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    const key = { access_key_id: 'GJAS9999', secret_access_key: 's', session_token: 't' };
    vi.mocked(api.issueUserStsCredentials).mockResolvedValue({ ...key, expiration: 1_900_000_000 });
    vi.mocked(api.getUserEndpoints)
      .mockReturnValueOnce(new Promise(() => {}))
      .mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValueOnce({ s3: ' ', table: '' })
      .mockResolvedValueOnce({ s3: url.S3, table: null })
      .mockResolvedValueOnce({ s3: '', dynamodb: url.DYNAMODB })
      .mockResolvedValueOnce({ s3: url.S3, table: url.DYNAMODB });
    wrap(<CredentialsView session={USER_SESSION} locale={locale} />);
    await user.click(screen.getByRole('combobox', { name: t('userView.key_scope', undefined, locale) }));
    await user.click(screen.getByRole('option', { name: t(`userView.scope_${scope}`, undefined, locale) }));
    await user.click(named('userView.key_create'));

    for (const [step, services] of [[], [], [], s3Only, tableOnly, both].entries()) {
      if (step) await user.click(named('nav.refresh'));
      const env = await copied('userView.copy_env');
      const exported = services.map((name) => `AWS_ENDPOINT_URL_${name}="${url[name]}"`);
      expect(env.match(/AWS_ENDPOINT_URL_\w+="[^"]*"/g) ?? []).toEqual(exported);
      const missing = screen.queryByText(/service address is not known|서비스 주소를 알 수 없습니다/);
      expect(Boolean(missing)).toBe(!services.length);
      if (!services.length) {
        expect(named('userView.copy_try')).toBeNull();
        expect(screen.queryByText(/^aws /)).toBeNull();
        continue;
      }
      const [first] = services;
      const command = await copied('userView.copy_try');
      expect(command).toBe(`${check[first]} --endpoint-url "\${AWS_ENDPOINT_URL_${first}:?}"`);
      expect(sent(command)).toBe('');
      expect(sent(`${env}\n${command}`)).toBe(`${check[first].slice(4)} --endpoint-url ${url[first]}\n`);
    }
    expect(api.issueUserStsCredentials).toHaveBeenCalledOnce();
  });

  describe('revoking the created key', () => {
    const lost = () => Promise.reject(new TypeError('Failed to fetch'));
    const answered = { headers: { 'x-amzn-requestid': 'req-1' } };
    const status = (code: number, body: string | null = null) => async () =>
      new Response(body, { ...answered, status: code });
    const button = () => screen.queryByRole('button', { name: /^(Revoke key|키 폐기)$/ })!;
    const user = userEvent.setup();
    let release: () => void;
    let send: ReturnType<typeof vi.fn<typeof fetch>>;
    let show: (now: object) => void;

    async function start(answer: () => Promise<Response>, locale: Locale = 'en') {
      const released = new Promise<void>((resolve) => (release = resolve));
      send = vi.fn<typeof fetch>(() => released.then(answer));
      vi.stubGlobal('fetch', send);
      vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
      const { rerender } = wrap(<CredentialsView session={ADMIN_SESSION} locale={locale} />);
      show = (now) => rerender(<CredentialsView session={{ ...ADMIN_SESSION, ...now }} locale={locale} />);
      await create('GJASAAAA1111');
      show({ csrf_token: 'csrf-later' }); // The key keeps the token of the session that created it.
    }
    async function create(id: string) {
      const key = { access_key_id: id, secret_access_key: `secret-${id}`, session_token: 'token' };
      vi.mocked(api.issueUserStsCredentials).mockResolvedValueOnce({ ...key, expiration: 1_900_000_000 });
      await user.click(screen.getByRole('button', { name: /^(Create key|키 만들기)$/ }));
      await screen.findByText(new RegExp(`secret-${id}`));
    }
    afterEach(() => {
      setLocale('en');
      vi.unstubAllGlobals();
    });

    it('asks first, sends one exact request and clears the key only after 204', async () => {
      await start(status(204));
      await user.click(button());
      expect(screen.getByRole('alertdialog', { name: 'Revoke key GJAS…1111?' })).toBeVisible();
      expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
      await user.keyboard('{Enter}');
      await waitFor(() => expect(button()).toHaveFocus());
      await user.click(button());
      await user.dblClick(button());
      expect(screen.queryByRole('alertdialog')).toBeNull();
      expect(screen.getByText(/secret-GJASAAAA1111/)).toBeVisible();
      await waitFor(() => expect(screen.getByText(t('userView.key_title'))).toHaveFocus());
      release();
      expect(await screen.findByRole('group', { name: 'Revoke key: done' })).toHaveTextContent('GJAS…1111');
      await waitFor(() => expect(screen.getByText(t('userView.key_title'))).toHaveFocus());
      expect(screen.queryByText(/GJASAAAA1111/)).toBeNull();
      expect(screen.queryByRole('button', { name: /Copy (variables|check)|Revoke/ })).toBeNull();
      const headers = expect.objectContaining({ 'X-CSRF-Token': ADMIN_SESSION.csrf_token });
      const init = { method: 'POST', body: '{"access_key_id":"GJASAAAA1111"}', headers };
      expect(send).toHaveBeenCalledExactlyOnceWith('/auth/revoke', expect.objectContaining(init));
    });

    it.each([
      ['en', '403', status(403), /: refused.*still works until 2030-03-17.*another administrator.*req-1/],
      ['en', '401', status(401), /: refused.*still works until 2030-03-17.*another admin.*sign in again/],
      ['ko', '401', status(401), /: 거부됨.*2030-03-17.*계속 쓸 수 있습니다.*다른 관리자.*다시 로그인/],
      ['en', 'no answer', lost, /: no answer.*as working until 2030-03-17.*revoke it again/],
      ['ko', 'no answer', lost, /: 응답 없음.*2030-03-17.*유효하다고 보세요.*다시 폐기/],
      ['en', '503', status(503), /: failed.*as working until/],
      ...[200, 201, 202].flatMap((code) =>
        [null, 'null', '{}'].map((body) => ['en', `${code} ${body}`, status(code, body), /: failed.*as working until/] as const),
      ),
      ['en', '205', status(205), /: failed.*as working until/],
    ] as const)('in %s tells an administrator what is known after %s', async (locale, _, answer, text) => {
      setLocale(locale);
      await start(answer, locale);
      await user.click(button());
      await user.click(button());
      release();
      const failure = await screen.findByRole('group', { name: /^(Revoke key|키 폐기): / });
      await user.click(within(failure).getAllByRole('button')[0]);
      expect(failure).toHaveTextContent(text);
      expect(failure).not.toHaveTextContent(/session|expired|세션|만료|권한/);
      expect(screen.getByText(/secret-GJASAAAA1111/)).toBeVisible();
      expect(button()).toBeEnabled();
      expect(send).toHaveBeenCalledOnce();
    });

    it('asks no other JSON caller for an exact status', async () => {
      for (const [code, body] of [[200, 'null'], [201, 'null'], [204, null]] as const) {
        vi.stubGlobal('fetch', status(code, body));
        await expect(api.fetchJson('/console/api/nullable')).resolves.toBeNull();
      }
    });

    it.each([
      ['en', false, /2030-03-17.*signing out does not.*administrator.*AWS_ACCESS_KEY_ID.*never the secret/],
      ['ko', undefined, /2030-03-17.*로그아웃해도.*관리자.*AWS_ACCESS_KEY_ID.*비밀 키는/],
    ] as const)('in %s offers no Revoke while is_admin is %s', async (locale, is_admin, text) => {
      await start(status(204), locale);
      await user.click(button());
      show({ is_admin });
      await waitFor(() => expect(button()).toBeNull());
      expect(screen.getByText(text)).toBeVisible();
      show({ is_admin: true });
      expect(screen.queryByRole('alertdialog')).toBeNull();
      expect(send).not.toHaveBeenCalled();
    });

    it('leaves a newer key alone when the answer for the earlier one is late', async () => {
      await start(status(204));
      await user.click(button());
      await user.click(button());
      await create('GJASBBBB2222');
      expect(button()).toBeDisabled();
      release();
      expect(await screen.findByRole('group', { name: 'Revoke key: done' })).toHaveTextContent('GJAS…1111');
      expect(screen.getByText(/secret-GJASBBBB2222/)).toBeVisible();
    });
  });

  it('paginates >5 usage spaces, displays truncated summary bytes, and degrades gracefully on usage error', async () => {
    const user = userEvent.setup();
    const spaces = Array.from({ length: 6 }, (_, i) => ({
      id: `sp-${i + 1}`,
      name: `space-${i + 1}`,
      kind: 'bucket' as const,
      dataset: i + 1,
      logical_bytes: 1024 * (i + 1),
      stored_bytes: 512 * (i + 1),
      item_count: 10 * (i + 1),
      truncated: i === 0,
      read_only: false,
      owner: 'alice',
      updated_at_ms: 1_700_000_000_000,
    }));
    vi.mocked(api.getUserUsage)
      .mockResolvedValueOnce({
        spaces,
        summary: {
          total_logical_bytes: 21 * 1024,
          total_stored_bytes: 10 * 1024,
          total_items: 210,
          bucket_logical_bytes: 21 * 1024,
          share_logical_bytes: 0,
          registry_logical_bytes: 0,
          bucket_count: 6,
          share_count: 0,
          registry_count: 0,
          truncated: true,
          captured_at_ms: 1_700_000_000_000,
        },
      })
      .mockRejectedValueOnce(new api.ApiError(503));

    wrap(<CredentialsView session={USER_SESSION} locale="en" />);

    expect(await screen.findByText('space-1')).toBeInTheDocument();
    expect(screen.getAllByText('>= 21.0 KiB').length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText('space-6')).not.toBeInTheDocument();

    const usageNav = screen.getByRole('navigation', { name: 'Credentials usage pagination' });
    await user.click(within(usageNav).getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('space-6')).toBeInTheDocument();

    // Clicking Refresh when usage endpoint fails marks last-good data stale inline without a toast
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText(/^Storage in use could not be refreshed\./)).toBeInTheDocument();
    expect(screen.getByText('space-6')).toBeInTheDocument();
    expect(screen.queryByText('Usage summary unavailable.')).not.toBeInTheDocument();
  });
});
