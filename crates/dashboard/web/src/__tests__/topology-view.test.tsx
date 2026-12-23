import { act, cleanup, fireEvent, render as renderUi, screen, waitFor, within } from '@testing-library/react';
import { Profiler } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import type { AdminPage } from '@/components/layout/consoleNav';
import { DiagnosticsModals, useAdminOverlays } from '@/components/modals/DiagnosticsModals';
import { NotificationProvider } from '@/components/shared/notifications';
import { ControllerContext } from '@/hooks/useConsolePolling';
import { type Locale, setLocale } from '@/lib/i18n';
import type { AgentCardView, ConsoleAdminOp } from '@/lib/types';
import { ClusterHealthPanel } from '@/views/admin/overview/ClusterHealthPanel';
import { computeClusterHealth, nodeIssues } from '@/views/admin/overview/clusterHealth';
import wire from './rust_wire_contracts.json';
import { TopologyView } from '@/views/admin/TopologyView';
import { ErasureAndTiersSection } from '@/views/admin/topology/ErasureAndTiersSection';
import { ADMIN_SESSION, FULL_CLUSTER_SNAPSHOT, LIVE_SYNC } from './fixtures';

const ERASURE = wire.erasure_summary_reply;
const PREFLIGHT = wire.preflight_report;

const SOURCES = {
  erasure: { subject: 'Protection', report: ERASURE, text: ERASURE.parity_layout },
  preflight: { subject: 'Readiness check', report: PREFLIGHT, text: 'Ready' },
} as const;

interface PendingRequest {
  signal: AbortSignal;
  respond: (body: unknown) => void;
  respondStatus: (status: number) => void;
}

function trackRequests() {
  const requests: Record<keyof typeof SOURCES, PendingRequest[]> = {
    erasure: [],
    preflight: [],
  };
  vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input);
    const source = path === '/console/api/ops/erasure'
      ? 'erasure'
      : path === '/console/api/ops/preflight'
        ? 'preflight'
        : null;
    if (!source || !init?.signal) throw new Error(`Unexpected request: ${path}`);

    const signal = init.signal;
    return new Promise<Response>((resolve, reject) => {
      signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true });
      requests[source].push({
        signal,
        respond: (body) => resolve(new Response(JSON.stringify(body), { status: 200 })),
        respondStatus: (status) => resolve(new Response(null, { status })),
      });
    });
  }));
  return requests;
}

const SETUP = { session: ADMIN_SESSION, signal: new AbortController().signal, onToast: vi.fn() };
const TOPOLOGY_PROPS: AdminViewsSharedProps & { page: AdminPage } = {
  page: 'topology/tiers',
  snapshot: FULL_CLUSTER_SNAPSHOT,
  telemetry: null,
  telemetrySync: LIVE_SYNC,
  csrfToken: 'csrf',
  onOpenDetail: vi.fn(),
  onTriggerAdminOp: vi.fn(),
  onRefresh: vi.fn(),
  onNavigate: vi.fn(),
};

const render = (ui: React.ReactElement) => renderUi(ui, { wrapper: NotificationProvider });

/** What the page says about the actions, and only there: one sentence in one status region. */
const why = () => {
  const said = screen.getAllByText(/^(They need a controller|Repair, cleanup .* load\.|Your account has no|Could not be loaded|Readiness checks that|The cluster reports)/);
  expect(said).toHaveLength(1);
  return said[0].closest('[role=status]')!;
};
const OPS = ['Scrub and repair', 'Free unused space', 'Start test run', 'Change leader of group grp-1'];

/** `onCommit` runs each time that the page has changed, before anything else can. */
function renderTopology(first: Partial<typeof FULL_CLUSTER_SNAPSHOT> = {}, onCommit = () => {}) {
  const page = (change: typeof first) => {
    const snapshot = { ...FULL_CLUSTER_SNAPSHOT, ...first, ...change };
    return (
      <Profiler id="page" onRender={onCommit}>
        <ControllerContext value={snapshot.mode === 'direct' ? null : snapshot.cluster_id}>
          <TopologyView {...TOPOLOGY_PROPS} snapshot={snapshot} />
        </ControllerContext>
      </Profiler>
    );
  };
  const view = render(page({}));
  return { ...view, show: (snapshot: typeof first) => view.rerender(page(snapshot)) };
}
/** All that the Protection card says. */
const protection = () => screen.getByText(/^(Protection|데이터 보호)$/, { selector: 'h3' }).parentElement!.parentElement!.textContent;
const cards = () => screen.queryAllByRole('group', { name: /Protection|Readiness/ }).length;

async function advance(ms: number) {
  await act(async () => vi.advanceTimersByTimeAsync(ms));
}

describe('Topology secondary resources', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-01-01T00:00:00Z'));
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it.each([204, 403, 503, 200])('blocks operations without valid evidence (HTTP %i)', async (status) => {
    const requests = trackRequests();
    renderTopology();
    await act(async () => {
      if (status === 200) {
        requests.erasure[0].respond({ ...ERASURE, resolution: {} });
        requests.preflight[0].respond({ ...PREFLIGHT, ready: 'true' });
      } else {
        requests.erasure[0].respondStatus(status);
        requests.preflight[0].respondStatus(status);
      }
    });
    expect(why()).toHaveTextContent(status === 403
      ? /no permission to view: Protection, Readiness check\. Ask an administrator/
      : /Could not be loaded: Protection, Readiness check\./);
    expect(screen.queryAllByText('Not loaded once since this page was opened.')).toHaveLength(status === 403 ? 0 : 1);
    expect(screen.queryByText(/node\(s\); new data is kept/)).not.toBeInTheDocument();
    expect(screen.queryByText('Ready')).not.toBeInTheDocument();
    for (const name of ['Scrub and repair', 'Free unused space', 'Change leader of group grp-1']) {
      expect(screen.getByRole('button', { name })).toBeDisabled();
    }
  });

  it('renders controller zeros and requires fresh readiness for actions', async () => {
    const requests = trackRequests();
    renderTopology();
    const scrub = screen.getByRole('button', { name: 'Scrub and repair' });
    expect(scrub).toBeDisabled();
    await act(async () => {
      requests.erasure[0].respond(wire.zero_node_erasure);
      requests.preflight[0].respond({ generated_at_ms: 0, ready: false, checks: [] });
    });
    expect(screen.getByText('0 replicas (no parity)')).toBeInTheDocument();
    expect(screen.getByText('0 node(s); new data is kept 0 times')).toBeInTheDocument();
    expect(scrub).toBeDisabled();
    await advance(5000);
    await act(async () => requests.preflight[1].respond(PREFLIGHT));
    expect(scrub).toBeEnabled();
    await act(async () => requests.erasure[1].respondStatus(403));
    expect(scrub).toBeDisabled();
  });

  const FAILED = { id: 'preflight.quorum', category: 'consensus', status: 'fail', summary: 'controller quorum active=false' };
  const unready = (...checks: object[]) => ({ ...PREFLIGHT, ready: false, checks: [...PREFLIGHT.checks, ...checks] });

  it.each<[string, string, object | number, RegExp]>([
    ['without a controller', 'direct', {}, /need a controller, .*single node\. Open a console that is connected to a controller/],
    ['with a controller that is down', 'cluster', 503, /Could not be loaded: .*check that the controller is running/],
    ['without permission', 'cluster', 403, /no permission/],
    ['with checks that failed', 'cluster', unready(FAILED, { ...FAILED, id: 'new', summary: 'clock skew' }), /not passed: controller quorum, clock skew\. The Protection card/],
    ['with no check named', 'cluster', unready(), /names no failed check/],
  ])('says once why the actions are off %s, and nothing when they are on', async (_, mode, answer, says) => {
    const requests = trackRequests();
    const { show } = renderTopology({ mode });
    const direct = mode === 'direct';
    const reply = (tick: number, preflight = answer, erasure: object | number = typeof answer === 'number' ? answer : ERASURE) => act(async () => {
      for (const [request, body] of [[requests.erasure[tick], erasure], [requests.preflight[tick], preflight]] as const) {
        if (typeof body === 'number') request.respondStatus(body);
        else request?.respond(body);
      }
    });
    const press = () => act(async () => OPS.forEach((name) => screen.getByRole('button', { name }).click()));
    const region = why();
    expect(region).toHaveTextContent(direct ? says : /are off while .* load\.$/);
    await reply(0);
    expect(why()).toBe(region);
    expect(region).toHaveTextContent(says);
    expect(screen.getByRole('combobox', { name: 'Node for these actions' })).toHaveAccessibleDescription(says);
    const changes = new MutationObserver(() => {});
    changes.observe(region, { subtree: true, childList: true, characterData: true, attributes: true });
    for (const tick of [1, 2]) {
      await advance(5000);
      await reply(tick);
    }
    expect([changes.takeRecords(), cards()]).toEqual([[], typeof answer === 'number' ? 2 : 0]);
    expect([requests.erasure.length, requests.preflight.length]).toEqual(direct ? [0, 0] : [3, 3]);
    if (direct) expect(protection()).toBe('ProtectionThe protection report needs a controller.');
    await press();
    expect(TOPOLOGY_PROPS.onTriggerAdminOp).not.toHaveBeenCalled();
    await (direct ? act(async () => show({ mode: 'cluster' })) : advance(5000));
    await reply(direct ? 0 : 3, PREFLIGHT, ERASURE);
    expect(region).toBeEmptyDOMElement();
    expect(region.parentElement).toHaveTextContent(/^$/);
    await press();
    expect(TOPOLOGY_PROPS.onTriggerAdminOp).toHaveBeenCalledTimes(OPS.length);
    vi.mocked(TOPOLOGY_PROPS.onTriggerAdminOp).mockClear();
  });

  it.each([
    ['no controller', { mode: 'direct', cluster_id: 'direct-agent' }, 0],
    ['another cluster', { cluster_id: 'B' }, 1],
  ])('keeps nothing of the reports through %s and back', async (_, other, asked) => {
    const requests = trackRequests();
    const on: number[] = [];
    const view = renderTopology({}, () => on.push(OPS.filter((name) => !screen.getByRole('button', { name }).matches(':disabled')).length));
    const sent = () => [requests.erasure.length, requests.preflight.length];
    const reply = (tick: number) => (requests.erasure[tick].respond(ERASURE), requests.preflight[tick].respond(PREFLIGHT));
    await act(async () => reply(0));
    expect(on.at(-1)).toBe(OPS.length);
    const timers = vi.getTimerCount();
    await advance(5000);
    on.length = 0;
    await act(async () => (view.show(other), requests.erasure[1].respond(ERASURE), requests.preflight[1].respondStatus(503)));
    expect(sent()).toEqual([2 + asked, 2 + asked]);
    await advance(2500);
    await act(async () => (view.show({}), asked && reply(2)));
    expect(sent()).toEqual([3 + asked, 3 + asked]);
    expect([on.length > 1, Math.max(...on), cards()]).toEqual([true, 0, 0]);
    await act(async () => reply(2 + asked));
    // Only changing the leader is on: the others need a node, to be chosen again.
    expect([on.at(-1), vi.getTimerCount()]).toEqual([1, timers]);
    for (const [ms, more] of [[4999, 0], [1, 1]]) {
      await advance(ms);
      expect(sent()).toEqual([3 + asked + more, 3 + asked + more]);
    }
  });

  it('says in Korean that the report needs a controller', () => {
    setLocale('ko');
    renderTopology({ mode: 'direct' });
    setLocale('en');
    expect(protection()).toBe('데이터 보호데이터 보호 보고를 보려면 컨트롤러가 필요합니다.');
  });

  it.each([
    ['erasure', 'preflight'],
    ['preflight', 'erasure'],
  ] as const)('commits %s independently while %s spans two snapshot captures', async (fast, slow) => {
    const requests = trackRequests();
    const view = renderTopology();

    expect(screen.getByText(`${SOURCES[fast].subject} · Loading`)).toBeInTheDocument();
    expect(screen.getByText(`${SOURCES[slow].subject} · Loading`)).toBeInTheDocument();
    expect(requests[fast]).toHaveLength(1);
    expect(requests[slow]).toHaveLength(1);

    await act(async () => requests[fast][0].respond(SOURCES[fast].report));
    expect(screen.getByText(SOURCES[fast].text)).toBeInTheDocument();
    expect(screen.getByText(`${SOURCES[slow].subject} · Loading`)).toBeInTheDocument();

    for (let tick = 1; tick <= 2; tick++) {
      await advance(5000);
      expect(requests[fast]).toHaveLength(tick + 1);
      expect(requests[slow]).toHaveLength(1);
      view.show({ captured_at_ms: FULL_CLUSTER_SNAPSHOT.captured_at_ms + tick * 5000 });
      expect(requests[fast]).toHaveLength(tick + 1);
      expect(requests[slow][0].signal.aborted).toBe(false);
      await act(async () => requests[fast][tick].respond(SOURCES[fast].report));
    }

    await act(async () => requests[slow][0].respond(SOURCES[slow].report));
    expect(screen.getByText(SOURCES[slow].text)).toBeInTheDocument();
    expect(screen.getByText(`${SOURCES[slow].subject} · Live, updated just now`)).toBeInTheDocument();
    expect(requests[slow]).toHaveLength(1);

    // The delayed source rejoins the next ordinary tick without an extra capture.
    await advance(5000);
    expect(requests[fast]).toHaveLength(4);
    expect(requests[slow]).toHaveLength(2);
  });

  it('preserves last-good data and independent error/age metadata through alternating failures and recovery', async () => {
    const requests = trackRequests();
    renderTopology();

    await act(async () => {
      requests.erasure[0].respond(ERASURE);
      requests.preflight[0].respondStatus(503);
    });
    expect(screen.getByText(ERASURE.parity_layout)).toBeInTheDocument();
    expect(why()).toHaveTextContent(/Could not be loaded: Readiness check\./);
    expect(screen.getByText('Not loaded once since this page was opened.')).toBeInTheDocument();
    expect(screen.queryByText('Ready')).not.toBeInTheDocument();

    await advance(5000);
    await act(async () => {
      requests.erasure[1].respondStatus(503);
      requests.preflight[1].respond(PREFLIGHT);
    });
    expect(why()).toHaveTextContent(/Could not be loaded: Protection\./);
    expect(screen.getByText('Last loaded 5 s ago.')).toBeInTheDocument();
    expect(screen.getByText('Protection · Report from 5 s ago')).toBeInTheDocument();
    expect(screen.getByText(ERASURE.parity_layout)).toBeInTheDocument();
    expect(screen.getByText('Ready')).toBeInTheDocument();
    expect(screen.getByText('Readiness check · Live, updated just now')).toBeInTheDocument();

    await advance(5000);
    const updatedErasure = { ...ERASURE, parity_layout: 'LRC(12+2+2)' };
    await act(async () => {
      requests.erasure[2].respond(updatedErasure);
      // A report-less 204 must not mark the retained preflight result live.
      requests.preflight[2].respondStatus(204);
    });
    expect(screen.getByText('Protection · Live, updated just now')).toBeInTheDocument();
    expect(screen.getByText(updatedErasure.parity_layout)).toBeInTheDocument();
    expect(screen.queryByText(ERASURE.parity_layout)).not.toBeInTheDocument();
    expect(why()).toHaveTextContent(/Could not be loaded: Readiness check\./);
    expect(screen.getByText('Readiness check · Report from 5 s ago')).toBeInTheDocument();
    expect(screen.getByText('Ready')).toBeInTheDocument();

    await advance(5000);
    await act(async () => requests.preflight[3].respond({ ...PREFLIGHT, ready: false }));
    expect(why()).not.toHaveTextContent(/Could not be loaded/);
    expect(screen.getByText('Readiness check · Live, updated just now')).toBeInTheDocument();
    expect(screen.queryByText('Ready')).not.toBeInTheDocument();
  });

  it('bounds in-flight requests through the real deadline, skips hidden ticks and cancels on unmount', async () => {
    const requests = trackRequests();
    const view = renderTopology();

    await advance(11_999);
    expect(requests.erasure).toHaveLength(1);
    expect(requests.preflight).toHaveLength(1);
    expect(screen.getByText('Protection · Loading')).toBeInTheDocument();

    await advance(1);
    expect(requests.erasure[0].signal.aborted).toBe(true);
    expect(requests.preflight[0].signal.aborted).toBe(true);
    expect(why()).toHaveTextContent(/Could not be loaded: Protection, Readiness check\./);

    vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    await advance(3000);
    expect(requests.erasure).toHaveLength(1);
    expect(requests.preflight).toHaveLength(1);

    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    await advance(5000);
    expect(requests.erasure).toHaveLength(2);
    expect(requests.preflight).toHaveLength(2);
    expect(requests.erasure[1].signal.aborted).toBe(false);
    expect(requests.preflight[1].signal.aborted).toBe(false);

    view.unmount();
    expect(requests.erasure[1].signal.aborted).toBe(true);
    expect(requests.preflight[1].signal.aborted).toBe(true);
    await advance(20_000);
    expect(requests.erasure).toHaveLength(2);
    expect(requests.preflight).toHaveLength(2);
  });
});

const section = (agents: AgentCardView[], canOperate = true, clusterId = 'A') => (
  <ErasureAndTiersSection
    clusterId={clusterId}
    agents={agents}
    canOperate={canOperate}
    off={canOperate ? null : { reason: 'loading' }}
    resolvedErasure={{ ...wire.zero_node_erasure, policy: 'auto' }}
    preflight={{ ...PREFLIGHT, checks: [] }}
    onTriggerAdminOp={vi.fn()}
  />
);
const nodes = (...ids: string[]) => ids.map((node_id) => ({ ...FULL_CLUSTER_SNAPSHOT.agents[0], node_id }));
const field = () => screen.getByRole('combobox', { name: 'Node for these actions', hidden: true });
const button = (name: string) => screen.getByRole<HTMLButtonElement>('button', { name, hidden: true });
const ACTIONS = ['Scrub and repair', 'Free unused space', 'Start test run'];
const enabled = () => ACTIONS.filter((name) => !button(name).matches(':disabled'));

/** Opens the list and takes a node with the keyboard alone. */
function choose(id: string) {
  fireEvent.keyDown(field(), { key: 'Enter' });
  fireEvent.keyDown(screen.getByRole('option', { name: `${id} Active` }), { key: 'Enter' });
}

describe('Target node of the repair actions', () => {
  it.each([
    [[], 'Choose a node', 'No node has joined yet'],
    [['a'], 'a Active', 'All actions here run on a.'],
    [[' '], 'Choose a node', /missing or used more than once: 1/],
    [['a', 'b'], 'Choose a node', 'All actions here run only on the node that you choose.'],
    [['a', 'a'], 'Choose a node', /missing or used more than once: 2/],
  ])('starts with the nodes %j', (ids, value, note) => {
    render(section(nodes(...ids)));
    expect(screen.getByText(note)).toBeInTheDocument();
    expect(field()).toHaveTextContent(value);
    expect(enabled()).toEqual(value === 'a Active' ? ACTIONS : []);
  });

  it.each([
    ['is gone', nodes('a', 'c'), 'A', /b is not in the latest report/],
    ['shares its ID', nodes('a', 'b', 'b'), 'A', /More than one node now reports the ID b/],
    ['is on another cluster', nodes('b'), 'B', /now shows a different cluster/],
  ])('keeps the choice by ID and drops it for good when the node %s', (_, next, cluster, reason) => {
    const view = render(section(nodes('a', 'b')));
    choose('b');
    view.rerender(section(nodes('c', 'b', 'a'), false));
    expect(field()).toHaveTextContent('b Active');
    expect(enabled()).toEqual([]);
    view.rerender(section(next, true, cluster));
    expect(screen.getByText(reason)).toBeInTheDocument();
    view.rerender(section(nodes('a', 'b'), true, cluster));
    expect(field()).toHaveTextContent('Choose a node');
    expect(enabled()).toEqual([]);
    choose('b');
    expect(enabled()).toEqual(ACTIONS);
  });
});

type NodeState = AgentCardView['node_state'];

const onSettled = vi.fn();

/** A page with the real overlays, on a cluster with the given nodes or without a report. Nodes come with Status. */
function Console({ cluster, ids = ['a', 'b'], state = 'active', page = 'topology/tiers' }: { cluster?: string; ids?: string[]; state?: NodeState; page?: AdminPage }) {
  const agents = nodes(...ids).map((agent) => ({ ...agent, node_state: state }));
  const snapshot = cluster ? { ...FULL_CLUSTER_SNAPSHOT, cluster_id: cluster, agents } : null;
  const overlays = useAdminOverlays({ ...SETUP, clusterId: cluster });
  const trigger = (op: ConsoleAdminOp) => void overlays.triggerAdminOp(op);
  const rest = { session: ADMIN_SESSION, autopilotStatus: null, onRefreshAdminState: onSettled };
  return (
    <>
      <button onClick={() => trigger({ action: 'node_drain', target_node_id: 'b' })}>Drain</button>
      <button onClick={() => overlays.openDetail({ kind: 'node', agent: agents[1] })}>Open b</button>
      {snapshot && <TopologyView {...TOPOLOGY_PROPS} page={page} snapshot={snapshot} onTriggerAdminOp={trigger} />}
      {snapshot && page === 'topology' && (
        <ClusterHealthPanel health={computeClusterHealth(snapshot)} capturedAtMs={0} onOpenDetail={vi.fn()} onNavigate={vi.fn()} />
      )}
      <DiagnosticsModals {...rest} overlays={overlays} clusterSnapshot={snapshot} onNavigate={vi.fn()} />
    </>
  );
}

describe('Confirmation of a guarded action', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    setLocale('en');
  });

  /** Cluster A with node b chosen. `sent` has every write that reaches the server. */
  async function openConsole(state?: NodeState, page?: AdminPage) {
    const server = { sent: [] as unknown[], hold: Promise.resolve(), reply: {} as object | string };
    vi.stubGlobal('fetch', async (path: string, init: RequestInit) => {
      if (path.endsWith('/erasure')) return new Response(JSON.stringify(ERASURE));
      if (path.endsWith('/preflight')) return new Response(JSON.stringify(PREFLIGHT));
      const body = JSON.parse(String(init.body));
      server.sent.push(body);
      await server.hold;
      if (!path.endsWith('/preview')) return new Response(typeof server.reply === 'string' ? server.reply : JSON.stringify(server.reply));
      const target = body.op.target_node_id ?? 'role:agent';
      const impact = { join_token_issue: { role: 'agent', node_bound: false, ttl_secs: '3600', max_uses: 1 }, gc_trigger: { mark_timeout_ms: '5000', dry_run: false }, repl_reconcile: {}, seal_segment: { dry_run: body.op.dry_run } }[String(body.op.action)] ?? { reason: body.op.reason ?? '' };
      const signed = { confirmation_token: 't', confirmation_digest: 'd', expires_at: 0, ttl_seconds: 60 };
      return new Response(JSON.stringify({ ...body.op, target, impact, expected_confirmation: target, ...signed }));
    });
    const view = render(<Console cluster="A" state={state} page={page} />);
    const show = (cluster?: string, ids?: string[], next = state) =>
      act(async () => view.rerender(<Console cluster={cluster} ids={ids} state={next} page={page} />));
    await show('A');
    if (!state) choose('b');
    return { server, show, start: (name: string) => act(async () => button(name).click()) };
  }

  it.each([
    ['Scrub and repair', { action: 'repl_reconcile', target_node_id: 'b' }],
    ['Free unused space', { action: 'gc_trigger', target_node_id: 'b', dry_run: false }],
  ])('%s runs on the chosen node only, whatever a refresh brings', async (name, op) => {
    const { server, show, start } = await openConsole();
    await start(name);
    await start('Cancel');
    await start(name);
    expect(server.sent).toEqual([{ op }, { op }]);
    await show('A', ['c', 'a']);
    fireEvent.change(screen.getByPlaceholderText('b'), { target: { value: 'b' } });
    await act(async () => screen.getByRole('button', { name }).click());
    expect(server.sent.slice(2)).toEqual([{ op, confirmation_token: 't', confirm_target: 'b' }]);
    expect(enabled()).toEqual([]);
  });

  it('closes a segment only as a test run until a real run is chosen again for this node and this time', async () => {
    const { server, show, start } = await openConsole();
    const real = () => screen.getByRole('radio', { name: /^Real run Permanently closes .* active when it runs/, hidden: true });
    const chosen = (name: string) => (fireEvent.click(real()), expect(button(name)).toBeEnabled());
    const op = { action: 'seal_segment', target_node_id: 'b', dry_run: false };
    chosen('Close data segment');
    await start('Close data segment');
    expect(screen.getByRole('alertdialog', { name: 'Close data segment' })).toHaveAccessibleDescription(/^b permanently closes/);
    expect(real()).not.toBeChecked();
    await start('Cancel');
    await start('Start test run');
    const dialog = screen.getByRole('alertdialog', { name: 'Close data segment (test run)', description: /^Test run: no segment is closed/ });
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'b' } });
    await start('Close data segment (test run)');
    const dry = { op: { ...op, dry_run: true } };
    chosen('Close data segment');
    choose('a');
    expect(real()).not.toBeChecked();
    chosen('Close data segment');
    await show('A', ['b', 'c']);
    expect(real()).toBeDisabled();
    expect(real()).not.toBeChecked();
    expect(server.sent).toEqual([{ op }, dry, { ...dry, confirmation_token: 't', confirm_target: 'b' }]);
  });

  const row = () => screen.getByRole('button', { name: /^(Unc|C)ordon b$/, hidden: true }).closest('tr')!;
  const sheetButton = (name: string) => within(screen.getByRole('dialog')).getByRole('button', { name });

  it.each([
    ['en', 'Cordon', 'node_cordon', 'active', 'Reason'],
    ['en', 'Drain', 'node_drain', 'active', 'Reason'],
    ['ko', '배치 재개', 'node_uncordon', 'cordoned', '사유'],
    ['ko', '드레인', 'node_drain', 'cordoned', '사유'],
    ['en', 'Uncordon', 'node_uncordon', 'draining', 'Reason'],
  ] as const)('%s, %s in the node sheet sends no reason and shows none', async (locale, name, action, state, reason) => {
    setLocale(locale);
    const { server, start } = await openConsole(state);
    await start('Open b');
    await act(async () => sheetButton(name).click());
    const op = { action, target_node_id: 'b' };
    expect(server.sent).toEqual([{ op }]);
    const dialog = screen.getByRole('alertdialog');
    expect(within(dialog).queryByText(reason)).toBeNull();
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'b' } });
    await act(async () => within(dialog).getAllByRole('button')[1].click());
    expect(server.sent.slice(1)).toEqual([{ op, confirmation_token: 't', confirm_target: 'b' }]);
  });

  it.each<[NodeState, ...string[]]>([
    ['active', 'Cordon', 'Drain'],
    ['cordoned', 'Uncordon', 'Drain'],
    ['draining', 'Uncordon'],
    ['maintenance', 'Cordon', 'Drain'],
    ['degraded', 'Cordon', 'Drain'],
    ['fenced', 'Cordon', 'Drain'],
  ])('offers the same for a node that is %s in the table and in the sheet', async (state, ...names) => {
    const { server, start } = await openConsole(state, 'topology');
    const offered = (root: HTMLElement) =>
      within(root).getAllByRole('button', { name: /^(Uncordon|Cordon|Drain)/ }).map((found) => found.textContent);
    expect(offered(row())).toEqual(names);
    for (const name of names) {
      await start(`${name} b`);
      expect(server.sent.splice(0)).toEqual([{ op: { action: `node_${name.toLowerCase()}`, target_node_id: 'b' } }]);
      await start('Cancel');
      expect(server.sent).toEqual([]);
    }
    await start('Open b');
    expect(offered(screen.getByRole('dialog'))).toEqual(names);
  });

  it.each([
    ['refused', { ok: false, audit_seq: 1, outcome: 'failed', detail: 'conflict: fenced storage store' }],
    ['accepted', { ok: true, audit_seq: 1, outcome: 'ok', detail: 'node state transitioned to active' }],
  ])('shows a node as draining until a report says otherwise when Uncordon is %s', async (_, reply) => {
    const { server, show, start } = await openConsole('draining', 'topology');
    const status = () => screen.getByRole('region', { name: /^Cluster health/, hidden: true });
    server.reply = reply;
    onSettled.mockClear();
    await start('Uncordon b');
    const dialog = screen.getByRole('alertdialog');
    expect(dialog).toHaveAccessibleDescription(/If all of its storage is fenced, the node refuses and keeps its state\.$/);
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'b' } });
    await start('Uncordon node');
    expect(server.sent).toHaveLength(2);
    expect(onSettled).toHaveBeenCalledOnce();
    expect(screen.getByRole('group', { name: `Uncordon node: ${reply.ok ? 'done' : 'failed'}` })).toBeInTheDocument();
    expect(row()).toHaveTextContent('Draining');
    expect(status()).toHaveTextContent('0 of 2 nodes active');
    expect(status()).toHaveTextContent(/bDraining\./);
    await start('Open b');
    expect(within(screen.getByRole('dialog')).getByText('Draining')).toBeInTheDocument();
    await show('A', undefined, 'active');
    expect(row()).toHaveTextContent('Active');
    expect(status()).not.toHaveTextContent('Draining');
    expect(within(screen.getByRole('dialog')).getByText('Active')).toBeInTheDocument();
  });

  it.each<[Locale, string, string, RegExp]>([
    ['en', 'Draining', 'this node', /requests and no new data.* is not moved, so .* not make the node safe to remove\.$/],
    ['ko', '드레인 중', '이 노드', /요청과 새 데이터를 .* 옮기지 않으므로, .* 안전하게 제거할 수 있는 것은 아닙니다\.$/],
  ])('says the same about draining in the issue, the sheet and the confirmation (%s)', async (locale, label, self, says) => {
    setLocale(locale);
    const { start } = await openConsole('draining');
    const [issue] = nodeIssues({ ...nodes('b')[0], node_state: 'draining' }, 0);
    expect(issue).toMatchObject({ title: label, detail: expect.stringMatching(says) });
    await start('Open b');
    const sheet = within(screen.getByRole('dialog'));
    expect(sheet.getByText(issue.detail)).toBeInTheDocument();
    expect(sheet.getByText(label)).toBeInTheDocument();
    await start('Drain');
    expect(screen.getByRole('alertdialog')).toHaveAccessibleDescription(
      issue.detail.replace(self, locale === 'en' ? 'b' : 'b 노드'),
    );
  });

  it.each([...ACTIONS, 'Drain'])('%s: only another cluster ends the confirmation', async (name) => {
    const { server, show, start } = await openConsole();
    await start(name);
    await show();
    await show('A');
    expect(screen.getByRole('alertdialog')).toBeInTheDocument();
    await show();
    await show('B');
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(enabled()).toEqual([]);

    let release = () => {};
    server.hold = new Promise((resolve) => (release = resolve));
    choose('b');
    await start(name);
    await show('A');
    await show('B');
    await act(async () => release());
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(enabled()).toEqual([]);
    expect(server.sent).toHaveLength(2);
  });

  describe('that issues a join token', () => {
    const [ID, SECRET] = ['1f'.repeat(16), '5a'.repeat(16)];
    const TOKEN = `gjt1.${ID}.${SECRET}.${'c3'.repeat(32)}`;
    const SUMMARY = { token_id: ID, role: 'agent', created_by: 'admin', created_at_ms: 1, expires_at_ms: 3_600_000, max_uses: 1, used_count: 0, revoked: false };
    const issued = (token: string, other = {}) => ({ ok: true, audit_seq: 42, detail: SECRET, payload_json: JSON.stringify({ token, summary: { ...SUMMARY, ...other } }) });
    const page = () => document.documentElement.outerHTML;
    const dialog = () => screen.queryByRole('alertdialog', { name: 'New join token' });
    const writeText = vi.fn();
    const issue = async (reply: object | string) => {
      writeText.mockReset().mockRejectedValueOnce(new Error('denied'));
      const view = await openConsole('active', 'topology');
      vi.stubGlobal('navigator', Object.assign(Object.create(navigator), { clipboard: { writeText } }));
      onSettled.mockClear();
      view.server.reply = reply;
      button('Issue join token').focus();
      await view.start('Issue join token');
      fireEvent.change(screen.getByRole('textbox'), { target: { value: 'role:agent' } });
      for (const run of Array(2).fill(screen.getByRole('button', { name: 'Issue join token' }))) fireEvent.click(run); // Twice, before any answer.
      await waitFor(() => expect([view.server.sent.length, onSettled.mock.calls.length]).toEqual([2, 1]));
      return view;
    };

    it('keeps it hidden until asked, copies it exactly, and forgets it on closing', async () => {
      const { show, start } = await issue(issued(TOKEN));
      await waitFor(() => expect(dialog()).toHaveFocus());
      await show('A', ['c']);
      expect(dialog()).toHaveTextContent(/The token is hidden.*GAMJA_JOIN_TOKEN.*Roleagent.*nameAny.*01:00:00 UTC.*Uses1/);
      expect(page()).not.toContain(SECRET);
      await start('Copy token');
      expect(dialog()).toHaveTextContent(/did not allow copying\. Try again/);
      await start('Copy token');
      expect(dialog()).not.toHaveTextContent(/did not allow/);
      expect(writeText.mock.calls).toEqual([[TOKEN], [TOKEN]]);
      await start('Show token');
      const value = screen.getByRole('textbox', { name: 'New join token' });
      expect([value.textContent, value.closest('[aria-live], [role=alert], [role=status]')]).toEqual([TOKEN, null]);
      expect(screen.getByRole('group').textContent).toBe('Issue join token: donerole:agent · audit #42');
      await start('Close');
      expect(page()).not.toContain(SECRET);
      await waitFor(() => expect(button('Issue join token')).toHaveFocus());
    });

    it.each(['hashchange', 'pagehide', 'another cluster'])('ends with %s', async (way) => {
      const { show } = await issue(issued(TOKEN));
      fireEvent.click(await screen.findByRole('button', { name: 'Show token' }));
      expect(page()).toContain(SECRET);
      await (way === 'another cluster' ? show('B') : fireEvent(window, new Event(way)));
      expect([dialog(), page().includes(SECRET)]).toEqual([null, false]);
    });

    it.each<[string, string, object | string]>([
      ['no payload', 'done', { ...issued(TOKEN), payload_json: null }],
      ['a longer token', 'done', issued(`${TOKEN}0`)],
      ['a token of another entry', 'done', issued(TOKEN, { token_id: SECRET })],
      ['another number of uses', 'done', issued(TOKEN, { max_uses: 2 })],
      ['an unknown field', 'done', issued(TOKEN, { secret: SECRET })],
      ['no result', 'no answer', { payload_json: TOKEN }],
      ['broken JSON', 'no answer', `{"ok":true,"payload_json":${SECRET}`],
    ])('warns once and says what to do after a reply with %s', async (_, end, reply) => {
      const { start } = await issue(reply);
      expect(screen.getByRole('group').textContent).toMatch(new RegExp(`^Issue join token: ${end}role:agent${end === 'done' ? ' · audit #42' : ''}\\D*issued.* cannot be shown.* revoke it and issue another`));
      await start('Show details'); // Only a card that stays has it.
      await start('Copy all');
      expect(writeText.mock.lastCall![0] + page()).toMatch(/^Issue join token(?!.*(5a5a5a|New join token))/s);
    });
  });
});

describe('ErasureAndTiersSection tier capacity distribution', () => {
  it.each([
    ['no share of 0 bytes', 0, 0, ['0', '0', '0'], ['0 B (0.0%)', '0 B (0.0%)']],
    ['each share of 1000 bytes', 1000, 250, ['80', '80', '240'], ['250 B (25.0%)', '750 B (75.0%)']],
  ])('renders %s', (_, committed_bytes, local_shard_bytes, [hot, coldStart, cold], texts) => {
    const [agent] = nodes('a');
    const disk = { ...agent.disk, committed_bytes };
    const replication = { ...agent.replication!, local_shard_bytes };
    const { container } = render(section([{ ...agent, disk, replication }]));
    const hotBar = container.querySelector('svg rect.fill-ink');
    const coldBar = container.querySelector('svg rect.fill-read');
    expect(hotBar).toHaveAttribute('width', hot);
    expect(coldBar).toHaveAttribute('x', coldStart);
    expect(coldBar).toHaveAttribute('width', cold);
    expect(screen.getAllByText(/ B \(/).map((value) => value.textContent)).toEqual(texts);
    expect(screen.queryByText(/100/)).not.toBeInTheDocument();
  });
});
