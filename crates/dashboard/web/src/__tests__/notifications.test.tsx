import * as React from 'react';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DOCK_CLASS,
  type DockFootprint,
  type DockNotificationState,
  NotificationProvider,
  type NotifyInput,
  useDockFootprint,
  useNotifications,
} from '@/components/shared/notifications';
import { MAX_VISIBLE_NOTIFICATIONS } from '@/components/shared/notifications/model';
import { NotificationCard } from '@/components/shared/notifications/NotificationCard';
import type { SyncState } from '@/hooks/useConsolePolling';
import { useSyncNotifications } from '@/hooks/useSyncNotifications';
import { ApiError } from '@/lib/api';

type Api = ReturnType<typeof useNotifications>;

function renderWithApi(children?: React.ReactNode) {
  const ref: { current: Api | null } = { current: null };
  function Capture() {
    ref.current = useNotifications();
    return null;
  }
  const utils = render(
    <NotificationProvider>
      <Capture />
      {children}
    </NotificationProvider>,
  );
  const api = () => {
    if (!ref.current) throw new Error('notifications not mounted');
    return ref.current;
  };
  return { ...utils, api };
}

function region() {
  return screen.getByRole('region', { name: 'Notifications' });
}

describe('NotificationProvider', () => {
  it('keeps the toast() shorthand: title-only with canonical NotifyTone defaulting to info', () => {
    const { api } = renderWithApi();
    act(() => api().toast('Saved bucket policy', 'success'));
    act(() => api().toast('Cluster healthy', 'info'));
    act(() => api().toast('Heads up'));

    const cards = within(region()).getAllByRole('status');
    expect(cards.map((c) => c.textContent)).toEqual([
      expect.stringContaining('Saved bucket policy'),
      expect.stringContaining('Cluster healthy'),
      expect.stringContaining('Heads up'),
    ]);
  });

  it('announces errors assertively and shows detail and action', () => {
    const onRetry = vi.fn();
    const { api } = renderWithApi();
    act(() =>
      api().notify({
        tone: 'error',
        title: 'Failed to delete bucket',
        detail: 'Bucket is not empty.',
        action: { label: 'Retry', onClick: onRetry },
      }),
    );

    const alert = within(region()).getByRole('alert');
    expect(alert).toHaveTextContent('Failed to delete bucket');
    expect(alert).toHaveTextContent('Bucket is not empty.');
    fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
    expect(onRetry).toHaveBeenCalledOnce();
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
  });

  describe('expiry', () => {
    const item = { id: 'n-1', tone: 'info', title: 'Copied', count: 1, revision: 0 } as const;
    const onDismiss = vi.fn();
    const card = (props: object = {}) => <NotificationCard item={item} onDismiss={onDismiss} {...props} />;
    const pass = (ms: number) => act(() => vi.advanceTimersByTime(ms));
    beforeEach(() => void vi.useFakeTimers().clearAllMocks());
    afterEach(() => vi.useRealTimers());

    it.each(Object.entries({ info: 4000, success: 4000, warning: 7000, error: 10_000 }))(
      'dismisses a visible %s after %i ms without any animation event; a new revision starts over',
      (tone, ms) => {
        const { rerender } = render(card({ item: { ...item, tone } }));
        pass(ms - 1);
        rerender(card({ item: { ...item, tone, revision: 1 } }));
        pass(ms - 1);
        expect(onDismiss).not.toHaveBeenCalled();
        pass(1);
        expect(onDismiss).toHaveBeenCalledExactlyOnceWith('n-1');
      },
    );

    it('holds while hidden, pointed at or focused, and goes on with its rest after the last hold', () => {
      const { rerender } = render(card());
      const status = screen.getByRole('status');
      const dismiss = screen.getByRole('button', { name: 'Dismiss notification' });
      const holds: [() => void, () => void][] = [
        [() => fireEvent.pointerEnter(status), () => fireEvent.pointerLeave(status)],
        [() => act(() => dismiss.focus()), () => act(() => dismiss.blur())],
      ];
      for (const [hold, release] of holds) {
        pass(1000);
        hold();
        pass(60_000);
        rerender(card({ visible: false }));
        release();
        expect(status).toHaveAttribute('data-notify-timer', 'paused');
        pass(60_000);
        rerender(card());
      }
      pass(1999);
      expect(onDismiss).not.toHaveBeenCalled();
      pass(1);
      expect(onDismiss).toHaveBeenCalledOnce();
    });

    it('never dismisses a persistent notification', () => {
      render(card({ item: { ...item, persist: true } }));
      pass(60_000);
      expect(onDismiss).not.toHaveBeenCalled();
    });
  });

  it('dedups by key: identical repeats count up, a changed message replaces in place', () => {
    const { api } = renderWithApi();
    const failure: NotifyInput = { key: 'upload', tone: 'error', title: 'Upload failed' };
    act(() => api().notify(failure));
    act(() => api().notify(failure));

    expect(within(region()).getAllByRole('alert')).toHaveLength(1);
    expect(screen.getByText('×2')).toBeInTheDocument();

    act(() => api().notify({ key: 'upload', tone: 'success', title: 'Upload finished' }));
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(region()).getByRole('status')).toHaveTextContent('Upload finished');
    expect(screen.queryByText(/^×/)).not.toBeInTheDocument();
  });

  it('caps the stack and evicts the oldest non-persistent notification first', () => {
    const { api } = renderWithApi();
    act(() => api().notify({ tone: 'error', title: 'Pinned', persist: true }));
    for (let i = 1; i <= MAX_VISIBLE_NOTIFICATIONS; i += 1) {
      act(() => api().toast(`Item ${i}`));
    }

    const titles = Array.from(region().querySelectorAll('[role="status"], [role="alert"]')).map(
      (c) => c.textContent ?? '',
    );
    expect(titles).toHaveLength(MAX_VISIBLE_NOTIFICATIONS);
    expect(titles[0]).toContain('Pinned');
    expect(titles.some((title) => title.includes('Item 1'))).toBe(false);
    // A persistent notification has no countdown.
    expect(region().querySelectorAll('[data-notify-timer]')).toHaveLength(MAX_VISIBLE_NOTIFICATIONS - 1);
  });

  it('dismisses by key and clears everything with Dismiss all', () => {
    const { api } = renderWithApi();
    act(() => api().notify({ key: 'sync', tone: 'error', title: 'Lost', persist: true }));
    act(() => api().toast('Other'));
    act(() => api().dismiss('sync'));
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();

    act(() => api().toast('Another'));
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss all' }));
    expect(within(region()).queryByRole('status')).not.toBeInTheDocument();
  });
});

describe('notification dock', () => {
  function Reporter({
    footprint,
    onState,
  }: {
    footprint: DockFootprint;
    onState?: (state: DockNotificationState) => void;
  }) {
    const state = useDockFootprint(footprint);
    React.useEffect(() => {
      onState?.(state);
    }, [onState, state]);
    return <span data-testid="dock-observer">{state}</span>;
  }

  it('tracks panel and idle footprints using the shared dock classes without inline styles', () => {
    const { rerender } = render(
      <NotificationProvider>
        <Reporter footprint="none" />
      </NotificationProvider>,
    );
    expect(region()).toHaveClass(DOCK_CLASS.notifications);
    expect(region()).toHaveAttribute('data-dock', 'none');
    expect(region()).toHaveAttribute('data-dock-notifications', 'idle');
    expect(region()).not.toHaveAttribute('style');

    rerender(
      <NotificationProvider>
        <Reporter footprint="panel" />
      </NotificationProvider>,
    );
    expect(region()).toHaveAttribute('data-dock', 'panel');
    expect(region()).toHaveAttribute('data-dock-notifications', 'idle');

    rerender(<NotificationProvider>{null}</NotificationProvider>);
    expect(region()).toHaveAttribute('data-dock', 'none');
  });

  it('broadcasts active/idle notification state to docked widgets and keeps Dismiss all pinned above the scrollable list', () => {
    const { api } = renderWithApi(<Reporter footprint="panel" />);
    expect(screen.getByTestId('dock-observer')).toHaveTextContent('idle');
    expect(region()).toHaveAttribute('data-dock-notifications', 'idle');

    act(() => api().toast('First notice'));
    expect(screen.getByTestId('dock-observer')).toHaveTextContent('active');
    expect(region()).toHaveAttribute('data-dock-notifications', 'active');

    act(() => api().toast('Second notice'));
    const dismissAll = within(region()).getByRole('button', { name: 'Dismiss all' });
    const list = region().querySelector(`.${DOCK_CLASS.notificationsList}`);
    expect(list).not.toBeNull();
    expect(list).not.toContainElement(dismissAll);
    expect(within(list as HTMLElement).getAllByRole('status')).toHaveLength(2);

    fireEvent.click(dismissAll);
    expect(screen.getByTestId('dock-observer')).toHaveTextContent('idle');
    expect(region()).toHaveAttribute('data-dock-notifications', 'idle');
  });

  it('is a safe no-op returning idle outside the provider', () => {
    expect(() => render(<Reporter footprint="panel" />)).not.toThrow();
    expect(screen.getByTestId('dock-observer')).toHaveTextContent('idle');
  });
});

describe('useSyncNotifications', () => {
  const LIVE: SyncState = { status: 'live', updatedAt: 1, error: null };
  const LOADING: SyncState = { status: 'loading', updatedAt: null, error: null };
  const errorSync = (updatedAt: number | null): SyncState => ({
    status: 'error',
    updatedAt,
    error: new ApiError(503),
  });

  function Harness({ sync, onRetry }: { sync: SyncState; onRetry: () => void }) {
    useSyncNotifications(sync, onRetry);
    return null;
  }

  function mount(initial: SyncState, onRetry = vi.fn()) {
    const view = render(
      <NotificationProvider>
        <Harness sync={initial} onRetry={onRetry} />
      </NotificationProvider>,
    );
    const update = (sync: SyncState) =>
      view.rerender(
        <NotificationProvider>
          <Harness sync={sync} onRetry={onRetry} />
        </NotificationProvider>,
      );
    return { update, onRetry };
  }

  it('raises a persistent error when a live connection drops and replaces it on recovery', () => {
    const { update, onRetry } = mount(LIVE);
    update(errorSync(1));

    const alert = within(region()).getByRole('alert');
    expect(alert).toHaveTextContent('Lost connection to the cluster');
    expect(alert).toHaveTextContent('The service is busy or temporarily unavailable.');
    expect(alert).not.toHaveAttribute('data-notify-timer');
    fireEvent.click(within(alert).getByRole('button', { name: 'Try again' }));
    expect(onRetry).toHaveBeenCalledOnce();

    update(LIVE);
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(region()).getByRole('status')).toHaveTextContent('Connection to the cluster restored');
  });

  it('leaves a failed first load to the inline error state', () => {
    const { update } = mount(LOADING);
    update(errorSync(null));
    update(LIVE);
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
    expect(within(region()).queryByRole('status')).not.toBeInTheDocument();
  });

  it('drops the lost-connection notice when the workspace resets', () => {
    const { update } = mount(LIVE);
    update(errorSync(1));
    update(LOADING);
    expect(within(region()).queryByRole('alert')).not.toBeInTheDocument();
  });
});
