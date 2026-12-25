import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ErrorState, StaleNotice } from '@/components/shared/state';
import {
  NotificationProvider,
  type Notifications,
  type NotifyTone,
  useNotifications,
} from '@/components/shared/notifications';
import { type Box, placeStack } from '@/components/shared/notifications/placement';
import type { SyncState } from '@/hooks/useConsolePolling';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { useSyncNotifications } from '@/hooks/useSyncNotifications';
import { ApiError } from '@/lib/api';
import { setLocale } from '@/lib/i18n';

let api: Notifications;
function Capture() {
  api = useNotifications();
  return null;
}
const mount = (children?: React.ReactNode) => {
  const page = (inner: React.ReactNode) => (
    <NotificationProvider>
      <Capture />
      <main id="main-content" tabIndex={-1}>{inner}</main>
    </NotificationProvider>
  );
  const view = render(page(children));
  return { ...view, update: (inner: React.ReactNode) => view.rerender(page(inner)) };
};
const card = (name: string | RegExp) => screen.getByRole('group', { name });
const cards = () => screen.queryAllByRole('group').map((group) => group.getAttribute('aria-label'));
const press = (name: string, inside: HTMLElement = document.body) =>
  fireEvent.click(within(inside).getByRole('button', { name }));
const pass = (ms: number) => act(() => vi.advanceTimersByTime(ms));
const tell = (tone: NotifyTone, title: string) => act(() => api.notify({ tone, title }));

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  setLocale('en');
});

describe('one operation, one card', () => {
  const drain = { action: 'Drain node', target: 'node-7', mode: 'Preview' };

  it.each([
    ['a refusal claims nothing about effects', new ApiError(409, 'Quorum would be lost'), 'Drain node: refused', null, 'Quorum would be lost'],
    ['a server failure may have left a part', new ApiError(502, 'peer reset'), 'Drain node: failed', 'Part of it may have taken effect', 'peer reset'],
    ['no answer may have run', new TypeError('Failed to fetch'), 'Drain node: no answer', 'It may have run', null],
  ])('%s', (_, error, title, note, detail) => {
    mount();
    act(() => api.failed(drain, error));
    press('Show details', card(title));
    expect(card(title)).toHaveTextContent('node-7 · Preview');
    for (const claim of ['Part of it', 'may have run']) {
      expect(card(title).textContent!.includes(claim)).toBe(Boolean(note?.includes(claim)));
    }
    if (detail) expect(within(card(title)).getByText(detail)).toBeInTheDocument();
  });

  it('says nothing about a cancelled request', () => {
    mount();
    act(() => api.failed(drain, new DOMException('', 'AbortError')));
    expect(cards()).toEqual([]);
  });

  it('copies exactly what the card says, and stays readable when the browser refuses', async () => {
    const detail = `replica ${'x'.repeat(300)} 복제본 <b>지연</b>`;
    const writeText = vi.fn().mockRejectedValueOnce(new Error('denied')).mockResolvedValue(undefined);
    vi.stubGlobal('navigator', Object.assign(Object.create(navigator), { clipboard: { writeText } }));
    mount();
    act(() => api.failed({ ...drain, mode: undefined }, null, { audit: '18446744073709551615', note: 'Check it.', detail }));
    const error = card('Drain node: failed');
    press('Show details', error);
    press('Copy all', error);
    expect(await within(error).findByRole('alert')).toHaveTextContent('did not allow copying');
    press('Copy all', error);
    expect(await screen.findByText('Copied', { selector: 'section > p' })).toBeInTheDocument();
    expect(within(error).queryByRole('alert')).not.toBeInTheDocument();
    expect(writeText).toHaveBeenLastCalledWith(
      `Drain node: failed\nTarget: node-7\nAudit log entry: #18446744073709551615\nWarning: Check it.\nMessage from the server: ${detail}`,
    );
    expect(cards()).toEqual(['Drain node: failed']);
  });
});

describe('the stack', () => {
  beforeEach(() => void vi.useFakeTimers());

  it.each([
    ['a plain success', { rows: [] }, 4000],
    ['a success with a value', { rows: [['Moved', '3']] as const }, 10_000],
    ['a success with a link', { link: { label: 'Open', href: '#/branches' } }, 10_000],
  ])('lets %s go after its time, not while pointed at, focused or unseen', (_, more, time) => {
    mount();
    for (const tone of ['error', 'warning'] as const) act(() => api.notify({ tone, title: tone, ...more }));
    act(() => api.notify({ tone: 'success', title: 'Saved', ...more }));
    const saved = card('Saved');
    const dismiss = within(saved).getByRole('button');
    const see = (hidden: boolean) => () => {
      vi.spyOn(document, 'hidden', 'get').mockReturnValue(hidden);
      fireEvent(document, new Event('visibilitychange'));
    };
    const holds: [() => void, () => void][] = [
      [() => fireEvent.pointerEnter(saved), () => fireEvent.pointerLeave(saved)],
      [() => act(() => dismiss.focus()), () => act(() => dismiss.blur())],
      [see(true), see(false)],
    ];
    for (const [hold, release] of holds) {
      pass(1000);
      hold();
      expect(saved).toHaveAttribute('data-notify-timer', 'paused');
      pass(60_000);
      release();
    }
    pass(time - 3001);
    expect(cards()).toEqual(['error', 'warning', 'Saved']);
    pass(1);
    expect(cards()).toEqual(['error', 'warning']);
  });

  it('keeps every error until its own ×, four at a time and the rest in the list', () => {
    mount();
    for (let n = 1; n <= 60; n += 1) tell(n % 2 ? 'error' : 'warning', `Event ${n}`);
    act(() => api.failed({ action: 'Drain node', reads: false }, new ApiError(500)));
    tell('success', 'Saved');
    // What the newest error may have done stays readable beside a later success.
    expect(screen.getByText(/^Part of it may have/, { selector: 'section p' })).toBeVisible();
    act(() => api.copied());
    press('Dismiss notification', card('Drain node: failed'));
    pass(600_000);
    expect(cards()).toEqual(['Event 57', 'Event 58', 'Event 59', 'Event 60']);
    press('56 more');
    expect(cards()).toHaveLength(60);
    press('Dismiss notification', card('Event 1'));
    press('Dismiss notification', card('Event 60'));
    press('Show fewer');
    expect(cards()).toEqual(['Event 56', 'Event 57', 'Event 58', 'Event 59']);
    expect(screen.getByRole('button', { name: '54 more' })).toBeInTheDocument();
  });

  it('says each message once: urgent as alert, the rest as status', () => {
    vi.stubGlobal('innerWidth', 390);
    mount();
    tell('error', 'Lost');
    expect(screen.getByRole('button')).toHaveTextContent(/^Lost1 message$/);
    tell('success', 'Saved');
    pass(100);
    expect(screen.getByRole('alert')).toHaveTextContent(/^Lost$/);
    expect(screen.getByRole('status')).toHaveTextContent(/^Saved$/);
    pass(1000);
    act(() => api.copied());
    pass(100);
    expect(screen.getByRole('alert')).toBeEmptyDOMElement();
    expect(screen.getByRole('status')).toHaveTextContent(/^Copied$/);
  });

  it('is reached and left by F8 and Escape, and gives the focus on when a card is dismissed', () => {
    mount(<input aria-label="Name" />);
    const field = screen.getByRole('textbox');
    act(() => field.focus());
    tell('error', 'First');
    tell('error', 'Second');
    expect(field).toHaveFocus();
    fireEvent.keyDown(field, { key: 'F8' });
    expect(card('Second')).toHaveFocus();
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(field).toHaveFocus();
    fireEvent.keyDown(field, { key: 'F8' });
    for (const name of ['Second', 'First']) {
      const dismiss = within(card(name)).getByRole('button', { name: 'Dismiss notification' });
      act(() => dismiss.focus());
      fireEvent.click(dismiss);
    }
    expect(field).toHaveFocus();
  });
});

describe('loads', () => {
  const Failed = ({ error, subject }: { error: Error; subject: string }) => <ErrorState error={error} subject={subject} />;

  it('one card speaks for all loads that got no answer; an answer has its own', () => {
    const offline = () => new TypeError('Failed to fetch');
    const { update } = mount([
      <Failed key="a" subject="tables" error={offline()} />,
      <Failed key="b" subject="hooks" error={offline()} />,
      <Failed key="c" subject="shares" error={new ApiError(500, 'Catalog busy', undefined, 'r-1')} />,
    ]);
    expect(cards()).toEqual(['Cannot reach the server', expect.stringMatching(/shares/)]);
    expect(within(screen.getByRole('main')).queryByText('Catalog busy')).not.toBeInTheDocument();
    update([<Failed key="c" subject="shares" error={new ApiError(500, 'Catalog busy', undefined, 'r-2')} />]);
    expect(cards()).toEqual([expect.stringMatching(/shares/)]);
    update(null);
    expect(cards()).toEqual([]);
  });

  it('counts the same failure while polling, and does not bring back a dismissed one', () => {
    const poll = () => <StaleNotice onRetry={vi.fn()} error={new ApiError(503, 'busy')} subject="hooks" updatedAt={1} />;
    const { update } = mount(poll());
    update(poll());
    expect(screen.getByText('×2')).toBeInTheDocument();
    press('Try again');
    expect(cards()).toHaveLength(1);
    update(poll());
    press('Dismiss notification');
    update(poll());
    expect(cards()).toEqual([]);
    press('Try again');
    expect(cards()).toEqual([]);
    update(poll());
    expect(cards()).toHaveLength(1);
  });

  it('keeps a shared failure through partial recovery until its last observer leaves', () => {
    const Sync = ({ sync }: { sync: SyncState }) => (useSyncNotifications(sync), null);
    const live = { status: 'live', updatedAt: 1, error: null } as const;
    const lost = { ...live, status: 'error', error: new TypeError('Failed to fetch') } as const;
    const other = <Failed key="other" subject="tables" error={lost.error} />;
    const { update } = mount(<Sync sync={live} />);
    update(<Sync sync={lost} />);
    update(<Sync sync={{ ...live, status: 'loading' }} />);
    expect(cards()).toEqual(['Cannot reach the server']);
    update(<><Sync sync={lost} />{other}</>);
    expect(screen.queryByText('×2')).not.toBeInTheDocument();
    tell('warning', 'Still active');
    update(<><Sync sync={live} />{other}</>);
    expect(cards()).toEqual(['Cannot reach the server', 'Still active', 'Connection to the cluster restored']);
    update(<Sync sync={live} />);
    expect(cards()).toEqual(['Still active', 'Connection to the cluster restored']);
    update(<Sync sync={{ ...lost, error: new TypeError('Failed to fetch') }} />);
    expect(cards().at(-1)).toBe('Cannot reach the server');
  });
});

it('shows the copied value nowhere', async () => {
  const Secret = () => {
    const { copy } = useCopyToClipboard();
    return <button onClick={() => void copy('s3cr3t')}>Copy</button>;
  };
  vi.stubGlobal('navigator', Object.assign(Object.create(navigator), { clipboard: { writeText: vi.fn() } }));
  mount(<Secret />);
  press('Copy');
  await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Copied'));
  expect(document.body).not.toHaveTextContent('s3cr3t');
});

it.each<[string, Box, Box[], Box[], object]>([
  ['stands in the corner', box(0, 0, 1440, 900), [], [], { right: 16, bottom: 16, width: 384, folded: false, reserve: false }],
  ['goes beside an open panel', box(0, 0, 1440, 900), [box(1080, 0, 1440, 900)], [], { right: 372, width: 384, folded: false, reserve: false }],
  ['is one line below a dialog without room beside it', box(0, 0, 800, 600), [box(144, 80, 656, 520)], [], { folded: true, reserve: true }],
  ['ends below the controls of a short page', box(0, 0, 1024, 768), [], [box(900, 100, 990, 132)], { height: 608, folded: false }],
  ['is one line where a control would lie under it', box(0, 0, 1024, 768), [], [box(900, 660, 990, 692)], { folded: true }],
  ['is one line on a phone', box(0, 0, 390, 844), [], [], { folded: true, width: 358 }],
])('%s', (_, view, layers, controls, place) => {
  expect(placeStack(view, layers, controls)).toMatchObject(place);
});

function box(left: number, top: number, right: number, bottom: number): Box {
  return { left, top, right, bottom };
}
