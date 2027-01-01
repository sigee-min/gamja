import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { NotificationProvider } from '@/components/shared/notifications';
import { utcTimestamp } from '@/lib/format';
import { getLocale, setLocale } from '@/lib/i18n';
import { functionClient } from '@/lib/api/functions';
import FunctionsView from '@/views/user/functions';

const name = 'worker';
const canonical = 'arn:gamja:function:us-west-2:root:function:';
const fn = { FunctionName: name, FunctionArn: 'arn:aws:lambda:us-west-2:000000000000:function:worker' };
const schedule = 'arn:gamja:scheduler:us-west-2:root:schedule/minutely';
const row = {
  function_name: name,
  request_id: 'req1',
  started_ms: 123,
  status: 'Succeeded',
  attempts: 2,
  duration_ms: 18,
  source: 'Schedule',
  payload_digest: 'digest',
};
const url = '/console/api/user/functions/';
const missingInvocation = () => ok({ code: 'InvocationNotFoundException' }, 404);
const capability = 'dead-letters/permission';
const permission = (allowed: boolean, target = name) =>
  ok({ action: 'lambda:RedriveDeadLetters', resource: canonical + target, allowed });
const ok = (value: unknown, status = 200) => Response.json(value, { status });
class Stream extends EventTarget {
  static current: Stream;
  close = vi.fn();
  constructor(public url: string) {
    super();
    Stream.current = this;
  }
  emit(type: string, status: string) {
    this.dispatchEvent(
      new MessageEvent('cloudevent', {
        data: JSON.stringify({
          id: type,
          type,
          time: '2026-12-10T00:00:00Z',
          data: {
            function_name: name,
            status,
            invocation_id: 'req1',
            started_ms: status === 'fired' ? undefined : 123,
          },
        }),
      }),
    );
  }
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

async function choose(user: ReturnType<typeof userEvent.setup>, label: string, option: string) {
  await user.click(await screen.findByRole('combobox', { name: label }));
  await user.click(await screen.findByRole('option', { name: option }));
}

async function mount(
  reply: (route: string, body: Record<string, unknown>) => Response | Promise<Response>,
  all: boolean | 'catalog-denied' = false,
  catalog: (marker?: string) => Response | Promise<Response> = () => ok({ Functions: [fn] }),
) {
  const catalogDenied = all === 'catalog-denied';
  const calls = vi.fn(reply);
  vi.stubGlobal('EventSource', Stream);
  vi.stubGlobal('fetch', async (path: string, init: RequestInit) => {
    expect(init.method).toBe('POST');
    expect(init.credentials).toBe('same-origin');
    expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('session');
    if (path === url + 'list') {
      return catalogDenied ? ok({}, 403) : catalog(JSON.parse(String(init.body)).marker);
    }
    return calls(path.replace(url, ''), JSON.parse(String(init.body)));
  });
  const user = userEvent.setup();
  const page = () => (
    <NotificationProvider>
      <FunctionsView csrf="session" buckets={{ status: 'ready', items: ['photos'], error: null }} />
    </NotificationProvider>
  );
  const view = render(page());
  if (catalogDenied) await screen.findByRole('alert');
  else if (all) await screen.findByRole('combobox', { name: 'Function' });
  else await choose(user, 'Function', name);
  return {
    calls,
    user,
    tab: (label: string) => user.click(screen.getByRole('tab', { name: label })),
    refreshLocale: () => view.rerender(page()),
    ...view,
  };
}

it('creates a schedule, retains its events, retries late detail and pages through empty filtered history', async () => {
  let visible = false;
  let reads = 0;
  const { calls, user, tab, unmount } = await mount((route, body) => {
    switch (route) {
      case 'triggers/list':
        return ok({
          EventSourceMappings: visible
            ? [{ UUID: 'm', State: 'Enabled', EventSourceArn: schedule }]
            : [],
        });
      case 'triggers/create':
        visible = true;
        return ok({});
      case 'invocations/get':
        return ++reads === 1 ? missingInvocation() : ok(row);
      case 'invocations/list':
        return ok(body.page ? { invocations: [row] } : { invocations: [], next_page: 'older' });
      default:
        throw new Error(route);
    }
  });
  const stream = Stream.current;
  expect(stream.url).toBe('/console/api/user/events/stream?function=worker');
  await tab('Triggers');
  fireEvent.change(screen.getByLabelText('Event source ARN'), { target: { value: schedule } });
  fireEvent.change(screen.getByLabelText('Schedule expression'), {
    target: { value: 'rate(1 minute)' },
  });
  await user.click(screen.getByText('Create trigger'));
  await screen.findByRole('row', { name: new RegExp(schedule) });
  expect(calls).toHaveBeenCalledWith('triggers/create', {
    FunctionName: name,
    EventSourceArn: schedule,
    ScheduleExpression: 'rate(1 minute)',
  });
  act(() => {
    stream.emit('gamja.schedule.fired', 'fired');
    stream.emit('gamja.function.invocation.succeeded', 'succeeded');
  });
  await tab('Live trace');
  expect(screen.getByText('gamja.schedule.fired')).toBeVisible();
  await choose(user, 'Event status', 'Succeeded');
  expect(screen.queryByText('gamja.schedule.fired')).toBeNull();
  await user.type(screen.getByLabelText('Event type'), 'invocation');
  await user.click(screen.getByText('Open req1'));
  await screen.findByText('digest');
  expect(reads).toBe(2);
  expect(calls).toHaveBeenCalledWith('invocations/get', {
    function: name,
    started_ms: 123,
    request_id: 'req1',
  });
  await tab('Invocation history');
  await choose(user, 'Invocation status', 'Succeeded');
  const since = '2026-01-01T12:00';
  fireEvent.change(screen.getByLabelText('From (local)'), { target: { value: since } });
  expect(screen.getByLabelText('From (local)')).toHaveAccessibleDescription(
    utcTimestamp(Date.parse(since)),
  );
  await user.click(await screen.findByText('Next page'));
  expect(await screen.findByText('Attempts 2')).toBeVisible();
  expect(screen.getByText('18 ms')).toBeVisible();
  expect(calls).toHaveBeenCalledWith('invocations/list', {
    function: name,
    status: 'Succeeded',
    since_ms: Date.parse(since),
    page: 'older',
  });
  unmount();
  expect(stream.close).toHaveBeenCalledOnce();
});

it('manages SQS mappings by UUID and scopes S3 notifications to the selected function', async () => {
  let state = '';
  const arn = 'arn:aws:sqs:us-west-2:root:jobs';
  const other = { UUID: 'id2', EventSourceArn: arn + '-long'.repeat(40), State: 'Enabled' };
  const { tab, user, calls } = await mount((route) => {
    if (route === 'triggers/s3')
      return ok([
        { catalog_arn: fn.FunctionArn, function_arn: canonical + name, events: ['s3:ObjectCreated:*'] },
        { catalog_arn: fn.FunctionArn, function_arn: canonical + name + ':prod', events: ['s3:ObjectRemoved:*'] },
        {
          catalog_arn: fn.FunctionArn.replace('000000000000', '123456789012'),
          function_arn: canonical.replace(':root:', ':123456789012:') + name,
          events: ['foreign'],
        },
        { catalog_arn: fn.FunctionArn + '2', function_arn: canonical + 'worker2', events: ['other'] },
      ]);
    if (route === 'triggers/list')
      return ok({
        EventSourceMappings: state ? [{ UUID: 'id', EventSourceArn: arn, State: state }, other] : [],
      });
    state = route.endsWith('delete') ? '' : route.endsWith('disable') ? 'Disabled' : 'Enabled';
    return ok({});
  });
  await tab('Triggers');
  await choose(user, 'Trigger source', 'SQS');
  fireEvent.change(screen.getByLabelText('Event source ARN'), { target: { value: arn } });
  await user.click(screen.getByText('Create trigger'));
  expect(calls).toHaveBeenCalledWith('triggers/create', {
    EventSourceArn: arn,
    FunctionName: name,
  });
  for (const action of ['Disable', 'Enable']) {
    await user.click((await screen.findAllByText(action))[0]);
    expect(calls).toHaveBeenCalledWith('triggers/' + action.toLowerCase(), { uuid: 'id' });
  }
  const deletions = () => calls.mock.calls.filter(([route]) => route === 'triggers/delete');
  const ask = async (row: number) => user.click((await screen.findAllByText('Delete'))[row]);
  await ask(1);
  expect(screen.getByRole('alertdialog')).toHaveTextContent(`${other.EventSourceArn} no longer starts`);
  await user.keyboard('{Escape}');
  await ask(0);
  expect(screen.getByRole('alertdialog')).toHaveTextContent(`${arn} no longer starts ${name}.`);
  expect(await screen.findByRole('button', { name: 'Cancel' })).toHaveFocus();
  expect(deletions()).toHaveLength(0);
  await user.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(deletions()).toHaveLength(0);
  await ask(0);
  const confirm = screen.getByRole('button', { name: 'Delete trigger' });
  act(() => [1, 2].forEach(() => confirm.click()));
  expect(deletions()).toEqual([['triggers/delete', { uuid: 'id' }]]);
  await choose(user, 'S3 bucket', 'photos');
  expect(await screen.findByText(/s3:ObjectCreated/)).toBeVisible();
  expect(screen.getByText(/s3:ObjectRemoved/)).toBeVisible();
  expect(screen.getByText(canonical + name + ':prod')).toBeVisible();
  expect(screen.queryByText(/foreign/)).toBeNull();
  expect(screen.queryByText(/other/)).toBeNull();
  expect(calls).toHaveBeenCalledWith('triggers/s3', { bucket: 'photos' });
});

/** The newest message about the redrive counts what has moved; between two goes the tab does. */
async function moved(count: number) {
  await waitFor(() => {
    for (const button of screen.queryAllByRole('button', { name: 'Show details' })) fireEvent.click(button);
    const cards = screen.queryAllByRole('group', { name: /^Redrive / }).map((card) => card.textContent);
    const paused = screen.queryByText(/^Moved \d messages?$/)?.textContent ?? '';
    expect(paused.startsWith(`Moved ${count} `) || cards.at(-1)?.includes(`Messages moved${count}`)).toBe(true);
  });
}

it.each([true, false])(
  'redrives a failed invocation, follows move progress and sees success (all=%s)',
  async (all) => {
    let empty = false;
    const { tab, user, calls } = await mount((route, body) => {
      switch (route) {
        case capability:
          return permission(true, all ? '*' : name);
        case 'dead-letters/list':
          return ok({
            dead_letters: empty
              ? []
              : [
                  {
                    function_name: name,
                    message_id: 'letter',
                    request_id: 'req1',
                    enqueued_at_ms: 123,
                    failure: {
                      attempts: 3,
                      last_error_type: 'Unhandled',
                      last_error_message: 'threw',
                    },
                  },
                ],
          });
        case 'dead-letters/redrive':
          if (!body.page) return ok({ redriven_count: 0, next_page: 'continue' });
          empty = true;
          Stream.current.emit('gamja.function.invocation.succeeded', 'succeeded');
          return ok({ redriven_count: 1 });
        default:
          throw new Error(route);
      }
    }, all);
    await tab('Dead letters');
    await screen.findByText('Unhandled');
    await user.click(screen.getByText(all ? 'Redrive all functions' : 'Redrive worker'));
    await moved(1);
    expect(await screen.findByText('No dead letters on this page')).toBeVisible();
    expect(calls).toHaveBeenCalledWith(capability, {
      ...(all ? {} : { function: name }),
    });
    expect(calls).toHaveBeenCalledWith('dead-letters/redrive', {
      ...(all ? {} : { function: name }),
      max_messages: 100,
      page: 'continue',
    });
    await tab('Live trace');
    expect(screen.getByText('gamja.function.invocation.succeeded')).toBeVisible();
  },
);

it.each([true, false])('checks account redrive when ListFunctions returns 403 (allow=%s)', async (allowed) => {
  const { tab, user, calls } = await mount((route) => {
    if (route === capability) return permission(allowed, '*');
    if (route === 'dead-letters/list')
      return ok({
        dead_letters: [
          { function_name: name, message_id: 'id', request_id: 'failed', enqueued_at_ms: 1 },
        ],
      });
    if (route === 'dead-letters/redrive') return ok({ redriven_count: 1 });
    throw new Error(route);
  }, 'catalog-denied');
  await tab('Dead letters');
  await screen.findByText('failed');
  expect(calls).toHaveBeenCalledWith(capability, {});
  const button = screen.getByText('Redrive all functions');
  if (allowed) {
    await user.click(button);
    await moved(1);
    expect(calls).toHaveBeenCalledWith('dead-letters/redrive', { max_messages: 100 });
  } else {
    await screen.findByText('Missing lambda:RedriveDeadLetters');
    expect(button).toBeDisabled();
    expect(calls).not.toHaveBeenCalledWith('dead-letters/redrive', expect.anything());
  }
});

it('names the missing action and prevents redrive for a denied principal', async () => {
  const { tab, calls } = await mount((route) =>
    route === capability ? permission(false) : ok({ dead_letters: [] }),
  );
  await tab('Dead letters');
  expect(await screen.findByText('Missing lambda:RedriveDeadLetters')).toBeVisible();
  expect(screen.getByText('Redrive worker')).toBeDisabled();
  expect(calls).not.toHaveBeenCalledWith('dead-letters/redrive', expect.anything());
});

it('bounds history retry and surfaces authorization errors immediately', async () => {
  vi.useFakeTimers();
  const fetcher = vi.fn(async () => missingInvocation());
  vi.stubGlobal('fetch', fetcher);
  const read = (signal = new AbortController().signal) =>
    functionClient('token').invocation(
      { function: name, request_id: 'req1', started_ms: 123 },
      signal,
    );
  const missing = read();
  await vi.runAllTimersAsync();
  expect(await missing).toBeNull();
  expect(fetcher).toHaveBeenCalledTimes(5);
  fetcher.mockResolvedValueOnce(ok({}, 403));
  await expect(read()).rejects.toMatchObject({ status: 403 });
  expect(fetcher).toHaveBeenCalledTimes(6);
  for (const body of [{}, { code: 'ResourceNotFoundException' }]) {
    fetcher.mockResolvedValueOnce(ok(body, 404));
    await expect(read()).rejects.toMatchObject({ status: 404 });
  }
  expect(fetcher).toHaveBeenCalledTimes(8);
  const controller = new AbortController();
  const cancelled = expect(read(controller.signal)).rejects.toMatchObject({ name: 'AbortError' });
  await vi.advanceTimersByTimeAsync(0);
  controller.abort();
  await vi.runAllTimersAsync();
  await cancelled;
  expect(fetcher).toHaveBeenCalledTimes(9);
});

it('fails closed if the gateway revokes a previously granted capability', async () => {
  const { tab, user, calls } = await mount((route) => {
    if (route === capability) return permission(true);
    if (route === 'dead-letters/list') return ok({ dead_letters: [] });
    return ok({ code: 'AccessDeniedException' }, 403);
  });
  await tab('Dead letters');
  await screen.findByText('No dead letters on this page');
  const button = screen.getByText('Redrive worker');
  await user.click(button);
  expect(await screen.findByText('Missing lambda:RedriveDeadLetters')).toBeVisible();
  expect(button).toBeDisabled();
  expect(calls.mock.calls.filter(([route]) => route === 'dead-letters/redrive')).toHaveLength(1);
});

it('reports SSE gaps, deduplicates replay and clears events on function change', async () => {
  const { user } = await mount(() => ok({}));
  const stream = Stream.current;
  act(() => {
    stream.dispatchEvent(new MessageEvent('resync'));
    stream.emit('gamja.schedule.fired', 'fired');
    stream.emit('gamja.schedule.fired', 'fired');
  });
  expect(screen.getByRole('group', { name: 'Live trace' })).toHaveTextContent('Some events were missed');
  expect(screen.getAllByText('gamja.schedule.fired')).toHaveLength(1);
  await choose(user, 'Function', 'All functions');
  expect(stream.close).toHaveBeenCalledOnce();
  expect(Stream.current.url).toBe('/console/api/user/events/stream');
  expect(screen.queryByText('gamja.schedule.fired')).toBeNull();
});

it('keeps the selected function, tab and stream when switching languages', async () => {
  const locale = getLocale();
  const { tab, refreshLocale, user } = await mount(() => ok({ invocations: [] }));
  const stream = Stream.current;
  await tab('Invocation history');
  await screen.findByText('No matching invocations on this page');
  try {
    setLocale('ko');
    refreshLocale();
    expect(screen.getByRole('tab', { name: '호출 기록' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('combobox', { name: '함수' })).toHaveTextContent(name);
    expect(stream.close).not.toHaveBeenCalled();
    await choose(user, '호출 상태', '성공');
    await choose(user, '호출 상태', '모든 상태');
    expect(screen.getByRole('combobox', { name: '호출 상태' })).toHaveTextContent('모든 상태');
  } finally {
    setLocale(locale);
  }
});

it('bounds sparse pages, resumes from the last cursor and stops on repetition', async () => {
  const pages: unknown[] = [];
  const { user, tab } = await mount((route, body) => {
    if (route === capability) return permission(true);
    if (route === 'dead-letters/list') return ok({ dead_letters: [] });
    pages.push(body.page);
    return ok({
      redriven_count: pages.length < 3 ? 0 : 1,
      next_page: ['a', 'b', 'c', 'c'][pages.length - 1],
    });
  });
  await tab('Dead letters');
  await user.click(await screen.findByText('Redrive worker'));
  await moved(1);
  expect(pages).toEqual([undefined, 'a', 'b']);
  await user.click(screen.getByText('Resume redrive'));
  await screen.findByText(/cursor repeated/);
  await moved(2);
  expect(pages).toEqual([undefined, 'a', 'b', 'c']);
  await user.click(screen.getByText('Resume redrive'));
  await moved(3);
  expect(pages).toEqual([undefined, 'a', 'b', 'c', 'c']);
});

it('retains confirmed moves and retries only the failed continuation', async () => {
  const pages: unknown[] = [];
  const { user, tab } = await mount((route, body) => {
    if (route === capability) return permission(true);
    if (route === 'dead-letters/list') return ok({ dead_letters: [] });
    pages.push(body.page);
    if (!body.page) return ok({ redriven_count: 2, next_page: 'retry' });
    return pages.length === 2 ? ok({}, 503) : ok({ redriven_count: 1 });
  });
  await tab('Dead letters');
  await user.click(await screen.findByText('Redrive worker'));
  await moved(2);
  await tab('Live trace');
  await tab('Dead letters');
  await user.click(await screen.findByText('Resume redrive'));
  await moved(3);
  expect(pages).toEqual([undefined, 'retry', 'retry']);
});

it.each(['done', 'more', 'failure'])('settles a %s move after catalog removal', async (outcome) => {
  let refresh!: (value: Response) => void;
  let finish!: (value: Response) => void;
  let initial = true;
  const { user, tab, calls } = await mount((route) => {
    if (route === capability) return permission(true);
    if (route === 'dead-letters/list') return ok({ dead_letters: [] });
    return new Promise<Response>((resolve) => { finish = resolve; });
  }, false, () => {
    if (!initial) return new Promise<Response>((resolve) => { refresh = resolve; });
    initial = false;
    return ok({ Functions: [fn] });
  });
  await tab('Dead letters');
  await user.click(screen.getByText('Refresh functions'));
  await user.click(screen.getByText('Redrive worker'));
  await act(async () => refresh(ok({ Functions: [] })));
  const selector = screen.getByRole('combobox', { name: 'Function' });
  expect(selector).toBeDisabled();
  await act(async () => finish(outcome === 'failure' ? ok({}, 500) :
    ok({ redriven_count: 2, next_page: outcome === 'more' ? 'stop' : undefined })));
  expect(selector).toBeEnabled();
  await moved(outcome === 'failure' ? 0 : 2);
  if (outcome === 'more') expect(screen.getByRole('group', { name: /^Redrive / })).toHaveTextContent('selected function is unavailable');
  expect(calls.mock.calls.filter(([route]) => route === 'dead-letters/redrive')).toEqual([
    ['dead-letters/redrive', { function: name, max_messages: 100 }],
  ]);
});

it.each(['catalog', 'Invocation history', 'Triggers', 'Dead letters'])(
  'retries and resets failed continuations for %s',
  async (list) => {
    const tokens: unknown[] = [];
    function load(token: unknown, first: object) {
      tokens.push(token);
      return token ? ok({}, 400) : ok(first);
    }
    const { user, tab } = await mount((route, body) => {
      if (route === capability) return permission(true);
      if (route === 'triggers/list') return load(body.marker, { EventSourceMappings: [], NextMarker: 'bad' });
      if (route === 'invocations/list') return load(body.page, { invocations: [], next_page: 'bad' });
      return load(body.page, { dead_letters: [], next_page: 'bad' });
    }, false, (marker) => list === 'catalog'
      ? load(marker, { Functions: [fn], NextMarker: 'bad' })
      : ok({ Functions: [fn] }));
    if (list !== 'catalog') await tab(list);
    await user.click(await screen.findByText('Next page'));
    await user.click(await screen.findByText('Try again'));
    await user.click(screen.getByText('First page'));
    await screen.findByText('Next page');
    expect(tokens).toEqual([undefined, 'bad', 'bad', undefined]);
  },
);

it('skips malformed trace fields and keeps unfamiliar string events newest first', async () => {
  const { user } = await mount(() => ok({}));
  const stream = Stream.current;
  act(() => {
    const data = { function_name: name, status: 'new' };
    for (const fields of [{ type: 1 }, { data: { ...data, error_type: {} } }, { time: [] }]) {
      stream.dispatchEvent(new MessageEvent('cloudevent', {
        data: JSON.stringify({ id: 'bad', time: 'now', type: 'future.bad', data, ...fields }),
      }));
    }
  });
  expect(screen.getByRole('group', { name: 'Live trace' })).toHaveTextContent('unreadable');
  await user.type(screen.getByLabelText('Event type'), 'future');
  act(() => {
    stream.emit('future.first', 'new');
    stream.emit('future.second', 'new');
    stream.emit('future.first', 'new');
  });
  expect(screen.getAllByText(/^future[.]/).map((item) => item.textContent)).toEqual([
    'future.first', 'future.second',
  ]);
});
