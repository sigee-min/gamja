import * as React from 'react';
import { flushSync } from 'react-dom';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, expectTypeOf, it, vi } from 'vitest';
import { AdminApp } from '@/apps/AdminApp';
import { UserApp } from '@/apps/UserApp';
import { buildHeatmapSlots } from '@/components/admin/telemetry/MicroStoreHeatmap';
import { niceMaxBytes } from '@/components/admin/telemetry/svgScale';
import { ADMIN_PAGES, USER_PAGES } from '@/components/layout/consoleNav';
import { lazyView, ViewErrorBoundary } from '@/components/layout/ViewBoundary';
import { ConsoleShell } from '@/components/layout/ConsoleShell';
import { DiagnosticsModals } from '@/components/modals/DiagnosticsModals';
import { DetailSheet, type DetailTarget } from '@/components/shared/DetailSheet';
import { DetailActionsSection } from '@/components/shared/detail-sheet/DetailActionsSection';
import { buildPilotContext } from '@/components/shared/detail-sheet/detailTypes';
import { PaginationBar, useSlicePagination } from '@/components/shared/PaginationBar';
import type { CommandGroup } from '@/components/ui/command';
import { NotificationProvider } from '@/components/shared/notifications';
import { MotionRoot } from '@/components/ui/motion';
import { TooltipProvider } from '@/components/ui/tooltip';
import { setLocale, t } from '@/lib/i18n';
import type { ClusterSnapshot, ClusterTelemetrySummary, Session } from '@/lib/types';
import { OverviewView } from '@/views/admin/OverviewView';
import { LoadOverTime } from '@/views/admin/overview/LoadOverTime';
import { computeOverviewMetrics } from '@/views/admin/overview/overviewMetrics';
import {
  ADMIN_SESSION,
  FULL_CLUSTER_SNAPSHOT,
  FULL_TELEMETRY,
  SAMPLE_AGENT,
  SAMPLE_TABLE,
  USER_SESSION,
  LIVE_SYNC,
} from './fixtures';

vi.mock('@/lib/i18n', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/i18n')>();
  return { ...actual, t: vi.fn(actual.t) };
});
vi.mock('@/components/admin/adminApi', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/components/admin/adminApi')>();
  return {
    ...actual,
    loadNodeSnapshotSafe: vi.fn().mockResolvedValue(null),
  };
});

describe('ConsoleShell & QuickOpenDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });
  afterEach(() => {
    setLocale('en');
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('renders the page title with only the menu, Quick Open and diagnostics buttons', () => {
    const onOpenDoctor = vi.fn();

    const { container } = render(
      <ConsoleShell
        session={ADMIN_SESSION}
        workspace="admin"
        pages={ADMIN_PAGES}
        hrefFor={(page) => `#/admin/${page}`}
        activePage="overview"
        locale="en"
        onWorkspaceChange={vi.fn()}
        onLocaleChange={vi.fn()}
        onSignOut={vi.fn()}
        onOpenPage={vi.fn()}
        quickOpenCommands={() => []}
        onOpenDoctor={onOpenDoctor}
      >
        <div>Body content</div>
      </ConsoleShell>,
    );

    const header = container.querySelector('header');
    expect(header).not.toBeNull();
    const h1 = within(header!).getByRole('heading', { level: 1, name: 'Status' });
    expect(h1).toBeInTheDocument();

    const headerButtons = within(header!).getAllByRole('button');
    // Mobile menu button + Quick Open + Doctor = 3 buttons; zero pulse strip or extra badges
    expect(headerButtons.map((b) => b.getAttribute('aria-label') ?? b.textContent)).toEqual([
      'Open menu',
      'Quick open',
      'Diagnose',
    ]);
    expect(within(header!).queryByText(/Healthy|Fenced|p99|IOPS/i)).toBeNull();
    expect(container.querySelectorAll('select')).toHaveLength(0);
  });

  describe('the mounted shell', () => {
    const renderShell = (isAdmin: boolean, commands: CommandGroup[] = []) => {
      const actions = {
        onWorkspaceChange: vi.fn(),
        onOpenCredentials: vi.fn(),
        onLocaleChange: vi.fn(),
        onSignOut: vi.fn(),
      };
      render(
        <ConsoleShell
          session={{ ...ADMIN_SESSION, is_admin: isAdmin }}
          workspace="user"
          pages={USER_PAGES}
          hrefFor={(page) => `#/${page}`}
          activePage="browser"
          locale="en"
          onOpenPage={vi.fn()}
          quickOpenCommands={() => commands}
          {...actions}
          onWorkspaceChange={isAdmin ? actions.onWorkspaceChange : undefined}
        >
          <div>Body content</div>
        </ConsoleShell>,
      );
      return { user: userEvent.setup(), actions };
    };
    const openMenu = async (user: ReturnType<typeof userEvent.setup>) => {
      await user.click(screen.getByRole('button', { name: 'Open menu' }));
      const sheet = await screen.findByRole('dialog');
      const trigger = within(sheet).getByRole('button', { name: 'Account menu' });
      await user.click(trigger);
      return { sheet, trigger, menu: await screen.findByRole('menu') };
    };

    it('keeps focus in the menu and closes one layer per Escape', async () => {
      const { user } = renderShell(false);
      const { sheet, trigger, menu } = await openMenu(user);
      expect(within(menu).queryByText('Workspace')).toBeNull();
      await user.tab();
      expect(menu).toContainElement(document.activeElement as HTMLElement);

      await user.keyboard('{Escape}');
      await waitFor(() => expect(menu).not.toBeInTheDocument());
      expect(sheet).toBeInTheDocument();
      expect(trigger).toHaveFocus();

      await user.keyboard('{Escape}');
      await waitFor(() => expect(sheet).not.toBeInTheDocument());
      const opener = screen.getByRole('button', { name: 'Open menu' });
      expect(opener).toHaveFocus();

      // Opened with the focus elsewhere, the shell still puts it on its own button.
      screen.getByRole('main').focus();
      fireEvent.click(opener);
      expect(await screen.findByRole('dialog')).toHaveAccessibleName('Menu');
      await user.keyboard('{Escape}');
      await waitFor(() => expect(opener).toHaveFocus());
    });

    it.each([
      ['Admin console', 'onWorkspaceChange', ['admin'], false],
      ['Credentials', 'onOpenCredentials', [], false],
      ['한국어', 'onLocaleChange', ['ko'], true],
      ['Sign out', 'onSignOut', [], true],
    ] as const)('runs %s once', async (name, action, args, sheetStays) => {
      const { user, actions } = renderShell(true);
      const { sheet, menu } = await openMenu(user);
      await user.click(within(menu).getByText(name));
      await waitFor(() => expect(menu).not.toBeInTheDocument());
      expect(actions[action].mock.calls.map((call) => call.slice(0, args.length))).toEqual([args]);
      for (const [key, fn] of Object.entries(actions)) if (key !== action) expect(fn).not.toHaveBeenCalled();
      await waitFor(() => expect(sheet.isConnected).toBe(sheetStays));
    });

    it('closes Quick Open before it runs the chosen command, once', async () => {
      const run = vi.fn(() => {
        flushSync(() => {});
        return screen.queryByRole('dialog');
      });
      renderShell(false, [
        { heading: 'quick_open.group_nodes', commands: [{ id: 'n', value: 'node', name: 'n', run }] },
      ]);
      await userEvent.keyboard('{Meta>}k{/Meta}node{Enter}');
      expect(run.mock.results).toEqual([{ type: 'return', value: null }]);
    });
  });

  const replies: Record<string, unknown> = {};
  const urls: string[] = [];
  const mount = async (App: React.ComponentType, session: Session, hash: string, name: string) => {
    Object.assign(replies, { '/auth/session': session, ...inventory(name) });
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      urls.push(`${url} ${init?.body ?? ''}`);
      return Response.json(replies[url.split('?')[0]] ?? {});
    });
    window.location.hash = hash;
    render(<App />, { wrapper: MotionRoot });
    await screen.findByRole('navigation');
  };
  const inventory = (name: string) => ({
    '/console/api/cluster/snapshot': {
      ...FULL_CLUSTER_SNAPSHOT,
      agents: [SAMPLE_AGENT],
      tables: [{ ...SAMPLE_TABLE, name }],
    },
    '/console/api/ops/telemetry': FULL_TELEMETRY,
    '/console/api/user/catalog': {
      buckets: ['node-1'],
      containers: [{ id: 'node-1', name: 'node-1' }],
    },
    '/console/api/user/files/shares': { shares: [{ id: 'sh-1', name }] },
    '/console/api/user/registry/query': { items: ['web/app'] },
    '/console/api/user/tables': {
      tables: [SAMPLE_TABLE],
      containers: [{ id: 'docs_rag', name: 'docs_rag' }],
    },
    '/console/api/user/volumes': { volumes: [{ id: 'vol-1', pvc_name: 'pgdata' }] },
  });
  const options = (from = 0) =>
    within(screen.getByRole('dialog'))
      .getAllByRole('option')
      .slice(from)
      .map((option) => option.textContent);

  it.each([
    [
      AdminApp,
      ADMIN_SESSION,
      '#/admin/security/audit',
      [
        ['blake3', 'Audit logSecurity', '#/admin/security/audit', '/audit'],
        ['doctor', 'Run diagnostics', '#/admin/security/audit', 'doctor'],
        ['reload', 'Refresh data', '#/admin/security/audit', 'cluster/snapshot'],
        ['node-1', 'node-1Active', '#/admin/topology', 'zone-a'],
        ['team', 'team1 parts', '#/admin/data', 'Primary key'],
      ],
    ],
    [
      UserApp,
      USER_SESSION,
      '#/credentials',
      [
        ['node-1', 'node-1S3', '#/browser', '"container":"node-1"'],
        ['sh-1', 'teamNFS', '#/files', '"share":"sh-1"'],
        ['oci web', 'web/appOCI', '#/registry', '"repository":"web/app"'],
        ['docs_rag', 'docs_ragTable', '#/browser', 'tables/docs_rag/items'],
        ['postgres sql', 'Data browser', '#/browser', 'SearchS3TableRDBKVVector'],
        ['vol-1', 'pgdataCSI', '#/volumes', 'volumes/vol-1/snapshots'],
      ],
    ],
  ] as const)('goes to the chosen resource (%o)', async (App, session, home, rows) => {
    const user = userEvent.setup();
    await mount(App, session, home, 'team');
    for (const [query, option, hash, proof] of rows) {
      await user.keyboard('{Meta>}k{/Meta}');
      await user.type(await screen.findByRole('combobox'), query);
      await waitFor(() => expect(options()).toEqual([option]));
      urls.length = 0;
      await user.keyboard('{Enter}');
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Quick open' })).toBeNull());
      expect(window.location.hash).toBe(hash);
      await waitFor(() =>
        expect([
          ...urls,
          (screen.queryByRole('dialog') ?? screen.getByRole('main')).textContent,
        ]).toContainEqual(expect.stringContaining(proof)),
      );
      await user.keyboard('{Escape}');
    }
  });

  it.each([
    [
      AdminApp,
      ADMIN_SESSION,
      ADMIN_PAGES.length,
      ['#/admin/security/audit'],
      'cluster/snapshot',
      {
        en: (name: string) => ['Run diagnostics', 'Refresh data', 'node-1Active', `${name}1 parts`],
        ko: (name: string) => ['진단 실행', '데이터 새로고침', 'node-1사용 중', `${name}파티션 1개`],
      },
    ],
    [
      UserApp,
      USER_SESSION,
      USER_PAGES.length,
      ['#/credentials', '#/files'],
      'files/shares',
      {
        en: (name: string) => ['node-1S3', `${name}NFS`, 'web/appOCI', 'docs_ragTable', 'pgdataCSI'],
        ko: (name: string) => ['node-1S3', `${name}NFS`, 'web/appOCI', 'docs_rag테이블', 'pgdataCSI'],
      },
    ],
  ] as const)(
    'builds the list only while open, from current data and locale (%o)',
    async (App, session, pages, route, source, list) => {
      const user = userEvent.setup();
      // Only the command of a table asks for these two words.
      const count = () =>
        vi.mocked(t).mock.calls.filter(([key]) => /quick_open\.(parts|tag_table)/.test(key)).length;
      vi.stubGlobal('PerformanceObserver', function (report: (list: object) => void) {
        return { observe: () => report({ getEntriesByName: () => ['paint'] }), disconnect() {} };
      });
      const timers = vi.spyOn(window, 'setInterval');
      await mount(App, session, route[0], 'first');
      const refresh = async (name: string) => {
        Object.assign(replies, inventory(name));
        urls.length = 0;
        for (const hash of route) {
          await act(async () => {
            window.location.hash = hash;
            window.dispatchEvent(new HashChangeEvent('hashchange'));
            timers.mock.calls.filter(([, ms]) => ms === 5000).forEach(([poll]) => (poll as () => void)());
          });
        }
        await waitFor(() => expect(urls).toContainEqual(expect.stringContaining(source)));
        await act(async () => {});
      };
      await refresh('first');
      await refresh('first');
      expect(count()).toBe(0);

      const button = screen.getByRole('button', { name: 'Quick open' });
      await user.click(button);
      await waitFor(() => expect(options(pages)).toEqual(list.en('first')));
      expect(count()).toBeGreaterThan(0);
      const shown = options().length;
      fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
      expect(screen.queryByRole('dialog')).toBeNull();
      expect(document.querySelectorAll('[inert] [cmdk-item]')).toHaveLength(shown);
      await waitFor(() => expect(button).toHaveFocus());

      expect(fireEvent.keyDown(button, { key: 'K', ctrlKey: true, shiftKey: true })).toBe(false);
      setLocale('ko');
      await refresh('second');
      await waitFor(() => expect(options(pages)).toEqual(list.ko('second')));
      fireEvent.keyDown(document.activeElement!, { key: 'k', metaKey: true });
      expect(screen.queryByRole('dialog')).toBeNull();

      setLocale('en');
      vi.mocked(t).mockClear();
      await refresh('third');
      expect(count()).toBe(0);
      await user.keyboard('{Control>}k{/Control}');
      expect(options(pages)).toEqual(list.en('third'));

      // The end of the session takes the open dialog and the shortcut with it.
      fireEvent.keyDown(screen.getByRole('button', { name: 'Account menu', hidden: true }), { key: 'Enter' });
      fireEvent.click(await screen.findByRole('menuitem', { name: 'Sign out', hidden: true }));
      expect(screen.queryByRole('dialog')).toBeNull();
      expect(fireEvent.keyDown(window, { key: 'k', metaKey: true })).toBe(true);
    },
  );
});

const overview = (
  telemetry: ClusterTelemetrySummary,
  snapshot: ClusterSnapshot = FULL_CLUSTER_SNAPSHOT,
  onOpenDetail: (target: DetailTarget) => void = vi.fn(),
) => (
  <TooltipProvider delayDuration={0}>
    <OverviewView
      snapshot={snapshot}
      telemetry={telemetry}
      csrfToken="csrf"
      onOpenDetail={onOpenDetail}
      onTriggerAdminOp={vi.fn()}
      onRefresh={vi.fn()}
      telemetrySync={LIVE_SYNC}
      onNavigate={vi.fn()}
    />
  </TooltipProvider>
);

describe('OverviewView 3-band visuals & DetailSheet', () => {
  it('renders the current readings, switchable charts, 64-bucket histogram, 64 device squares -> 452px DetailSheet, space & workload mix', async () => {
    const user = userEvent.setup();

    function OverviewWithDetail() {
      const [detailTarget, setDetailTarget] = React.useState<DetailTarget | null>(null);
      const [detailOpen, setDetailOpen] = React.useState(false);

      return (
        <TooltipProvider>
          {overview(FULL_TELEMETRY, FULL_CLUSTER_SNAPSHOT, (target) => {
            setDetailTarget(target);
            setDetailOpen(true);
          })}
          <DetailSheet
            target={detailTarget}
            open={detailOpen}
            onOpenChange={setDetailOpen}
            onNodeAction={vi.fn()}
            onAskPilot={vi.fn()}
          />
        </TooltipProvider>
      );
    }

    render(<OverviewWithDetail />);

    // Current readings
    expect(screen.getByText('Space')).toBeInTheDocument();
    expect(screen.getByText('Operations')).toBeInTheDocument();
    expect(screen.getByText('Throughput', { selector: 'h4' })).toBeInTheDocument();
    expect(screen.getByText('p99 latency', { selector: 'h4' })).toBeInTheDocument();
    expect(screen.getByText('98.0% of reads from cache')).toBeInTheDocument();
    expect(screen.getByText('p50 0.42 ms')).toBeInTheDocument();

    // Charts 15m -> 1h -> 6h switchable
    expect(screen.getByText(/high 12k\/s/)).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: '1 hour' }));
    await waitFor(() => expect(screen.getByText(/high 9\.5k\/s/)).toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: '6 hours' }));
    await waitFor(() => expect(screen.getByText(/high 6\.2k\/s/)).toBeInTheDocument());

    // 64-bucket latency histogram
    await user.click(screen.getByText('How the requests are spread'));
    const histSvg = screen.getByRole('img', { name: /by latency\. p50 420 µs\. p99 4\.5 ms$/ });
    expect(histSvg.querySelectorAll('rect')).toHaveLength(64);
    // Joined or not, the rows count every request: 62 buckets of 10, one of 400 and one of 120.
    const rows = within(histSvg.closest('details')!).getAllByRole('listitem');
    expect(rows.reduce((sum, row) => sum + Number(row.lastChild!.textContent), 0)).toBe(1140);
    expect(rows[0]).toHaveTextContent('up to 512 ns100');
    expect(rows.at(-1)).toHaveTextContent('longer than 1.15 min270');

    // 64 device squares
    expect(screen.getByText('Devices shown: 64')).toBeInTheDocument();
    const firstCellBtn = screen.getByRole('button', { name: 'node-1:disk-0: 25%, Normal' });
    const heatmap = screen.getByRole('list', { name: 'Devices by memory load' });
    expect(within(heatmap).getAllByRole('button')).toHaveLength(64);
    expect(heatmap.querySelectorAll('button:not([aria-disabled])')).toHaveLength(1);
    expect(heatmap.querySelectorAll('[aria-disabled="true"]')).toHaveLength(63);

    // Stored data, memory & workload mix (check before opening modal DetailSheet)
    expect(screen.getByText('Stored data and disk')).toBeInTheDocument();
    expect(screen.getByText('120 GiB of data takes 40.0 GiB on disk')).toBeInTheDocument();
    expect(screen.getByText('512 MiB of 1.0 GiB')).toBeInTheDocument();
    expect(screen.getByText('60.0 GiB free, 40% of 100 GiB used')).toBeInTheDocument();
    expect(screen.getByText('By service, 120 GiB measured')).toBeInTheDocument();
    expect(screen.getByText('60.0 GiB · 50%')).toBeInTheDocument();

    // Clicking a cell opens the 452px right DetailSheet
    await user.click(firstCellBtn);
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveClass('max-w-[452px]');
    expect(within(dialog).getByText('device-00')).toBeInTheDocument();
    expect(within(dialog).getByText('Ask Pilot')).toBeInTheDocument();
    expect(dialog).toHaveAccessibleName('device-00');
    expect(dialog).toHaveAccessibleDescription('Readydev-uuid-00');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(firstCellBtn).toHaveFocus());
  });

  it('keeps an open node sheet on the node of the latest report', () => {
    type Props = React.ComponentProps<typeof DiagnosticsModals>;
    const opened = { ...SAMPLE_AGENT, last_heartbeat_ms: 1_700_000_000_000 };
    const detailTarget = { kind: 'node', agent: opened };
    const overlays = { detailOpen: true, detailTarget } as Props['overlays'];
    const sheet = (agents: (typeof opened)[]) => (
      <DiagnosticsModals
        {...({ session: ADMIN_SESSION, autopilotStatus: null } as Props)}
        clusterSnapshot={{ ...FULL_CLUSTER_SNAPSHOT, captured_at_ms: 1_700_000_600_000, agents }}
        overlays={overlays}
      />
    );
    const fresh = { ...opened, last_heartbeat_ms: 1_700_000_600_000 };
    const { rerender } = render(sheet([fresh]));
    expect(screen.queryByRole('list', { name: 'Open problems' })).toBeNull();

    rerender(sheet([{ ...fresh, node_state: 'fenced' }]));
    const problems = screen.getByRole('list', { name: 'Open problems' });
    expect(within(problems).getAllByRole('listitem')).toHaveLength(1);
    expect(problems).toHaveTextContent('Fenced.');

    for (const agents of [[], [fresh, fresh]]) {
      rerender(sheet(agents));
      expect(screen.getByText(/^The latest report has no single node/)).toBeInTheDocument();
    }
  });

  it('requires an owner for every micro-store detail target', () => {
    type OwnerlessTarget = { kind: 'micro_store'; device: (typeof SAMPLE_AGENT.devices)[number] };
    expectTypeOf<OwnerlessTarget>().not.toExtend<DetailTarget>();
    expectTypeOf<OwnerlessTarget & { nodeId: undefined }>().not.toExtend<DetailTarget>();
  });

  it.each(['node-1', 'node-2'])(
    'dispatches micro-store actions to owner %s, not the device label',
    (nodeId) => {
      const device = SAMPLE_AGENT.devices[0];
      const target: DetailTarget = { kind: 'micro_store', device, nodeId };
      const onNodeAction = vi.fn();
      const { rerender } = render(<DetailActionsSection target={target} onNodeAction={onNodeAction} />);

      fireEvent.click(screen.getByRole('button', { name: 'Trigger GC' }));
      fireEvent.click(screen.getByRole('button', { name: 'Scrub' }));
      expect(onNodeAction.mock.calls).toEqual([
        ['gc_trigger', nodeId],
        ['scrub', nodeId],
      ]);
      expect(buildPilotContext(target).summary).toBe(
        `Micro-Store device-00 (${device.state}, ${device.kind}) on ${nodeId}`,
      );

      rerender(<DetailActionsSection target={target} />);
      expect(screen.queryByRole('button')).not.toBeInTheDocument();
    },
  );

  it('joins mixed node-only and reordered device telemetry by the full node/disk identity', async () => {
    const device0 = SAMPLE_AGENT.devices[0];
    const device7 = { ...device0, id: 7, uuid: 'node-1-disk-7' };
    const otherDevice0 = { ...device0, uuid: 'node-2-disk-0' };
    const snapshot = {
      ...FULL_CLUSTER_SNAPSHOT,
      agents: [
        { ...SAMPLE_AGENT, node_id: 'node-empty', devices: [] },
        { ...SAMPLE_AGENT, node_id: 'node-2', devices: [otherDevice0] },
        { ...SAMPLE_AGENT, devices: [device7, device0] },
      ],
    };
    const cells = [
      'node-empty',
      'node-1:disk-0',
      'node-1:disk-7',
      'node-2:disk-0',
      'node-2:disk-9',
    ].map((id, index) => ({
      id,
      latency_ms: index + 1,
      pressure_pct: 90 - index * 10,
      in_flight_maintenance: [],
      memory_lease_bytes: 1024,
    }));
    const telemetry = { ...FULL_TELEMETRY, micro_stores: cells };
    const metrics = computeOverviewMetrics(snapshot, telemetry, null);
    const onOpenDetail = vi.fn();
    const user = userEvent.setup();
    render(overview(telemetry, snapshot, onOpenDetail));

    const heatmap = within(screen.getByRole('list', { name: 'Devices by memory load' }));
    expect(screen.getByText('Devices shown: 5')).toBeInTheDocument();
    const label = (id: string) => {
      const pct = cells.find((cell) => cell.id === id)!.pressure_pct;
      return `${id}: ${pct}%, ${pct >= 85 ? 'Very high' : pct >= 65 ? 'High' : 'Normal'}`;
    };
    expect(metrics.heatmapSlots).toEqual([
      { slotIndex: 0, kind: 'telemetry-only', cell: cells[0] },
      { slotIndex: 1, kind: 'device', cell: cells[1], device: device0, nodeId: 'node-1' },
      { slotIndex: 2, kind: 'device', cell: cells[2], device: device7, nodeId: 'node-1' },
      { slotIndex: 3, kind: 'device', cell: cells[3], device: otherDevice0, nodeId: 'node-2' },
      { slotIndex: 4, kind: 'telemetry-only', cell: cells[4] },
    ]);

    for (const id of ['node-empty', 'node-2:disk-9']) {
      const button = heatmap.getByRole('button', { name: label(id) });
      expect(button).toHaveAttribute('aria-disabled', 'true');
      await user.hover(button);
      expect(within(await screen.findByRole('tooltip')).getByText(id)).toBeInTheDocument();
      fireEvent.click(button);
      await user.unhover(button);
      await waitFor(() => expect(screen.queryByRole('tooltip')).not.toBeInTheDocument());
    }
    expect(onOpenDetail).not.toHaveBeenCalled();

    for (const id of ['node-1:disk-0', 'node-1:disk-7', 'node-2:disk-0']) {
      const button = heatmap.getByRole('button', { name: label(id) });
      await user.hover(button);
      expect(within(await screen.findByRole('tooltip')).getByText(id)).toBeInTheDocument();
      await user.click(button);
      await user.unhover(button);
      await waitFor(() => expect(screen.queryByRole('tooltip')).not.toBeInTheDocument());
    }
    expect(onOpenDetail.mock.calls).toEqual([
      [{ kind: 'micro_store', device: device0, nodeId: 'node-1' }],
      [{ kind: 'micro_store', device: device7, nodeId: 'node-1' }],
      [{ kind: 'micro_store', device: otherDevice0, nodeId: 'node-2' }],
    ]);
  });

  it('caps slots at 64 and never manufactures a cell or resolves an ambiguous device', () => {
    const devices = Array.from({ length: 65 }, (_, id) => ({
      ...SAMPLE_AGENT.devices[0],
      id,
      uuid: `device-${id}`,
    }));
    const cells = devices.map((device) => ({
      id: `node-1:disk-${device.id}`,
      latency_ms: 1,
      pressure_pct: 10,
      in_flight_maintenance: [],
      memory_lease_bytes: 1024,
    }));
    const agent = { ...SAMPLE_AGENT, devices: [...devices].reverse() };
    const slots = buildHeatmapSlots(cells, [agent]);

    expect(slots).toHaveLength(64);
    expect(slots).toEqual(
      cells.slice(0, 64).map((cell, slotIndex) => ({
        slotIndex,
        kind: 'device',
        cell,
        device: devices[slotIndex],
        nodeId: 'node-1',
      })),
    );
    expect(buildHeatmapSlots([], [agent])).toEqual([]);
    const ambiguousAgent = {
      ...agent,
      devices: [devices[0], { ...devices[0], uuid: 'ambiguous' }],
    };
    const telemetryOnly = { slotIndex: 0, kind: 'telemetry-only', cell: cells[0] };
    expect(buildHeatmapSlots([cells[0]], [ambiguousAgent])[0]).toEqual(telemetryOnly);
    expect(buildHeatmapSlots([cells[0]], [])[0]).toEqual(telemetryOnly);
    const idle = { ...cells[0]!, pressure_pct: 0, latency_ms: 0 };
    expect(buildHeatmapSlots([idle], [])).toEqual([{ ...telemetryOnly, cell: idle }]);
  });

  it('renders measured idle rates but does not let provider rollup placeholders hide positive series rates', () => {
    const placeholderTelemetry = {
      ...FULL_TELEMETRY,
      total_iops: 0,
      total_bandwidth_bps: 0,
      nodes: FULL_TELEMETRY.nodes.map((n) => ({
        ...n,
        cpu_usage_pct: 0,
        iops_read: 0,
        iops_write: 0,
        throughput_read_bps: 0,
        throughput_write_bps: 0,
        p99_latency_us: 0,
        samples: [],
      })),
    };
    const idleTelemetry = {
      ...placeholderTelemetry,
      read_write_series: {
        '15m': [
          {
            ts_ms: 1_700_000_060_000,
            read_bps: 300_000_000,
            write_bps: 150_000_000,
            read_iops: 12000,
            write_iops: 6500,
          },
          { ts_ms: 1_700_000_120_000, read_bps: 0, write_bps: 0, read_iops: 0, write_iops: 0 },
        ],
        '1h': [],
        '6h': [],
      },
    };

    const { rerender } = render(overview(idleTelemetry));

    expect(screen.getByText('0 B/s', { selector: 'p' })).toBeInTheDocument();
    for (const idle of ['Read: 0 B/s', 'Write: 0 B/s', 'Read: 0/s', 'Write: 0/s'])
      expect(screen.getByText(idle)).toBeInTheDocument();
    expect(screen.queryByText('450 MB/s')).toBeNull();

    // Provider fallback keeps its nonempty nodes and default-only rollup, attaching the live bands.
    rerender(overview(placeholderTelemetry));

    expect(screen.getByText('450 MB/s')).toBeInTheDocument();
    for (const rate of ['Read: 300 MB/s', 'Write: 150 MB/s', 'Read: 12k/s', 'Write: 6.5k/s'])
      expect(screen.getByText(rate)).toBeInTheDocument();
    for (const idle of ['Read: 0 B/s', 'Write: 0 B/s', 'Read: 0/s', 'Write: 0/s'])
      expect(screen.queryByText(idle)).toBeNull();
  });
});

// The minutes of a quarter of an hour without a read or a write sample, and the spans to hatch.
it.each([
  ['only writes', [], [5, 6], [[4, 7]]],
  ['only reads', [5, 6], [], [[4, 7]]],
  ['both, at overlapping times', [5, 6], [6, 7], [[4, 8]]],
  ['both, at different times', [2], [10], [[1, 3], [9, 11]]],
  ['nothing', [], [], []],
])('hatches each span once when %s went unmeasured', (_, noRead, noWrite, spans) => {
  const end = FULL_CLUSTER_SNAPSHOT.captured_at_ms;
  const metrics = computeOverviewMetrics(FULL_CLUSTER_SNAPSHOT, FULL_TELEMETRY, null);
  const points = Array.from({ length: 16 }, (_, i) => {
    const [read, write] = [noRead, noWrite].map((missing: number[]) => (missing.includes(i) ? null : i * 10));
    return { ts_ms: end - (15 - i) * 60_000, read_iops: read, write_iops: write, read_bps: read, write_bps: write };
  });
  metrics.history['15m'] = { scope: 'cluster', points };
  render(<LoadOverTime metrics={metrics} capturedAtMs={end} nodeName={null} marks={[]} />);

  const chart = screen.getByRole('img', { name: /^Operations/ });
  const hatched = [...chart.parentElement!.querySelectorAll('[data-gap]')].map((rect) => {
    const [x, width] = ['x', 'width'].map((name) => (parseFloat(rect.getAttribute(name)!) * 15) / 100);
    return [x, x + width].map(Math.round);
  });
  expect(hatched).toEqual(spans);
  // Each line breaks only where its own samples are missing.
  const starts = ['read', 'write'].map((line) => chart.querySelector(`.stroke-${line}`)!.getAttribute('d')!.split('M').length - 1);
  expect(starts).toEqual([noRead, noWrite].map((missing) => (missing.length > 0 ? 2 : 1)));
  expect(/Shading marks missing samples/.test(chart.getAttribute('aria-label')!)).toBe(spans.length > 0);
  expect(screen.queryAllByText(/Shading marks missing samples/)).toHaveLength(spans.length > 0 ? 2 : 0);
});

it('ends a byte scale at a round binary value that holds the highest sample', () => {
  const [MiB, GiB] = [1024 ** 2, 1024 ** 3];
  const tops = [8 * GiB, 512 * MiB, 1023 * MiB, GiB, 1.5 * GiB, 300 * GiB].map(niceMaxBytes);
  expect(tops).toEqual([10 * GiB, 1000 * MiB, GiB, GiB, 2 * GiB, 500 * GiB]);
  expect(niceMaxBytes(0)).toBeGreaterThan(0);
});

describe('PaginationBar', () => {
  it('slices pages, resets to page 1 on size change, and uses Radix Select with 5/10/25/50 options', async () => {
    const user = userEvent.setup();
    const items = Array.from({ length: 23 }, (_, i) => `item-${i + 1}`);

    function PagedHarness() {
      const paged = useSlicePagination(items, 10);

      return (
        <div>
          <ul data-testid="rows">
            {paged.rows.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
          <PaginationBar {...paged.barProps} />
        </div>
      );
    }

    const { container } = render(<PagedHarness />);
    expect(container.querySelectorAll('select')).toHaveLength(0);
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('Page 2 of 3')).toBeInTheDocument();
    expect(screen.getByText('item-11')).toBeInTheDocument();
    expect(screen.getByText('item-20')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('Page 3 of 3')).toBeInTheDocument();
    expect(screen.getByText('item-21')).toBeInTheDocument();

    // Open Radix Select for rows per page and select 5 -> resets to page 1
    await user.click(screen.getByRole('combobox', { name: 'Rows' }));
    for (const opt of ['5', '10', '25', '50']) {
      expect(screen.getByRole('option', { name: opt })).toBeInTheDocument();
    }
    await user.click(screen.getByRole('option', { name: '5' }));

    await waitFor(() => expect(screen.getByText('Page 1 of 5')).toBeInTheDocument());
    expect(screen.getByText('item-1')).toBeInTheDocument();
    expect(screen.queryByText('item-6')).toBeNull();
  });

  it('hides itself when every row fits at the smallest page size', () => {
    const noop = () => undefined;
    const { rerender } = render(
      <PaginationBar total={5} page={1} pageSize={10} onPageChange={noop} onPageSizeChange={noop} />,
    );
    expect(screen.queryByRole('navigation', { name: 'Table pagination' })).toBeNull();

    rerender(<PaginationBar total={6} page={1} pageSize={10} onPageChange={noop} onPageSizeChange={noop} />);
    expect(screen.getByRole('navigation', { name: 'Table pagination' })).toBeInTheDocument();
  });

  it('ViewErrorBoundary catches view errors, retries cleanly, and resets on route key change', async () => {
    const user = userEvent.setup();
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReset = vi.fn();
    let shouldThrow = true;

    function Bomb({ label }: { label: string }) {
      if (shouldThrow) {
        throw new Error('boom from view');
      }
      return <div>{label}</div>;
    }

    const { rerender } = render(
      <ViewErrorBoundary resetKey="admin:security" onReset={onReset}>
        <Bomb label="Security ok" />
      </ViewErrorBoundary>,
      { wrapper: NotificationProvider },
    );

    const card = screen.getByRole('group', { name: 'View failed to render' });
    fireEvent.click(within(card).getByRole('button', { name: 'Show details' }));
    expect(within(card).getByText('boom from view')).toBeInTheDocument();

    shouldThrow = false;
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(screen.getByText('Security ok')).toBeInTheDocument();
    expect(onReset).toHaveBeenCalledTimes(1);

    shouldThrow = true;
    rerender(
      <ViewErrorBoundary resetKey="admin:security" onReset={onReset}>
        <Bomb label="Security ok" />
      </ViewErrorBoundary>,
    );
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();

    shouldThrow = false;
    rerender(
      <ViewErrorBoundary resetKey="admin:overview" onReset={onReset}>
        <Bomb label="Overview ok" />
      </ViewErrorBoundary>,
    );
    expect(screen.getByText('Overview ok')).toBeInTheDocument();
    expect(onReset).toHaveBeenCalledTimes(1);
    consoleErr.mockRestore();
  });
});

describe('Lazy view recovery', () => {
  it.each([
    ['admin:security', '/console/#/admin/security', new TypeError('Network request failed')],
    ['user:files', '/console/user/#/files', 'Chunk unavailable'],
    ['user:browser', '/console/user/#/browser', null],
  ])('reloads the current route after a failed %s import', async (route, path, rejection) => {
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReset = vi.fn();
    const reload = vi.fn();
    const url = new URL(path, window.location.href).href;
    vi.stubGlobal('location', { href: url, reload });
    const load = vi.fn<() => Promise<{ default: () => React.ReactNode }>>()
      .mockRejectedValueOnce(rejection)
      .mockResolvedValue({ default: () => <div>View loaded</div> });
    const FailedView = lazyView(load);
    try {
      const { rerender, unmount } = render(
        <ViewErrorBoundary resetKey={route} onReset={onReset}>
          <React.Suspense fallback={<div>Loading</div>}>
            <FailedView />
          </React.Suspense>
        </ViewErrorBoundary>,
        { wrapper: NotificationProvider },
      );
      const card = await screen.findByRole('group', { name: 'View failed to load' });
      if (rejection) {
        fireEvent.click(within(card).getByRole('button', { name: 'Show details' }));
        expect(card).toHaveTextContent(rejection instanceof Error ? rejection.message : rejection);
      }
      expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
      expect(reload).not.toHaveBeenCalled();

      // Leaving the failed view still clears the local boundary.
      rerender(
        <ViewErrorBoundary resetKey="another-view" onReset={onReset}>
          <div>Another view</div>
        </ViewErrorBoundary>,
      );
      expect(screen.getByText('Another view')).toBeInTheDocument();
      rerender(
        <ViewErrorBoundary resetKey={route} onReset={onReset}>
          <React.Suspense fallback={<div>Loading</div>}>
            <FailedView />
          </React.Suspense>
        </ViewErrorBoundary>,
      );
      // The old React.lazy object retains its rejected promise across navigation.
      fireEvent.click(await screen.findByRole('button', { name: 'Reload page' }));
      expect(reload).toHaveBeenCalledExactlyOnceWith();
      expect(window.location.href).toBe(url);
      expect(onReset).not.toHaveBeenCalled();
      expect(load).toHaveBeenCalledTimes(1);

      // A document reload creates fresh lazy objects; simulate that in jsdom.
      unmount();
      const FreshView = lazyView(load);
      render(
        <ViewErrorBoundary resetKey={route} onReset={onReset}>
          <React.Suspense fallback={<div>Loading</div>}>
            <FreshView />
          </React.Suspense>
        </ViewErrorBoundary>,
        { wrapper: NotificationProvider },
      );
      expect(await screen.findByText('View loaded')).toBeInTheDocument();
      expect(load).toHaveBeenCalledTimes(2);
      expect(reload).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
      consoleErr.mockRestore();
    }
  });

  it('locally retries render errors even inside a successfully imported lazy view', async () => {
    const consoleErr = vi.spyOn(console, 'error').mockImplementation(() => {});
    const reload = vi.fn();
    vi.stubGlobal('location', { href: window.location.href, reload });
    const onReset = vi.fn();
    let shouldThrow = true;
    const load = vi.fn(async () => ({
      default: () => {
        if (shouldThrow) throw new Error('Failed to fetch dynamically imported module');
        return <div>View rendered</div>;
      },
    }));
    const LazyView = lazyView(load);
    try {
      render(
        <ViewErrorBoundary resetKey="admin:overview" onReset={onReset}>
          <React.Suspense fallback={<div>Loading</div>}>
            <LazyView />
          </React.Suspense>
        </ViewErrorBoundary>,
        { wrapper: NotificationProvider },
      );
      await screen.findByRole('group', { name: 'View failed to render' });
      expect(screen.queryByRole('button', { name: 'Reload page' })).toBeNull();
      shouldThrow = false;
      fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
      expect(screen.getByText('View rendered')).toBeInTheDocument();
      expect(onReset).toHaveBeenCalledTimes(1);
      expect(load).toHaveBeenCalledTimes(1);
      expect(reload).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
      consoleErr.mockRestore();
    }
  });
});
