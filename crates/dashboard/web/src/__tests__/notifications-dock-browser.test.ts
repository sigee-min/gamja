// @vitest-environment node
import { spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setImmediate, setTimeout as delay } from 'node:timers/promises';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { createServer, type Plugin, type ViteDevServer } from 'vite';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { resolveWebPath, WEB_ALIASES } from '../../vite.config.ts';
import { SAMPLE_PRESCRIPTIONS } from './fixtures';

const WEB_ROOT = resolveWebPath();
const HARNESS_HTML_PATH = '/__dock_layout_harness.html';
const HARNESS_MODULE_ID = '/@dock-layout-harness.tsx';
const HARNESS_VIRTUAL_ID = resolve(__dirname, '__dock-layout-harness.virtual.tsx');

interface RectBox {
  top: number;
  right: number;
  bottom: number;
  left: number;
  width: number;
  height: number;
}

interface Layout {
  viewport: { width: number; height: number };
  stack: RectBox;
  /** The one line of the folded stack, if it is folded. */
  line: string | null;
  cards: { title: string; rect: RectBox; timer: string | null; free: boolean }[];
  panel: RectBox | null;
  /** Everything a person can press or type into outside of the stack, and whether they can. */
  controls: { name: string; rect: RectBox; free: boolean }[];
}

function findChromiumBinary(): string {
  const candidates = [
    process.env.CHROME_BIN,
    process.env.CHROMIUM_BIN,
    // Skip the Linux desktop wrapper and its XDG setup on headless runners.
    '/opt/google/chrome/chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
  ].filter((value): value is string => Boolean(value));

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `No Chromium/Chrome binary found for browser-layout regression tests (checked: ${candidates.join(', ')}). Set CHROME_BIN to a Chromium executable.`,
  );
}

function createHarnessPlugin(): Plugin {
  const prescriptionsPayload = JSON.stringify({
    prescriptions: SAMPLE_PRESCRIPTIONS,
    total: SAMPLE_PRESCRIPTIONS.length,
  });
  const askPayload = JSON.stringify({
    configured: true,
    mode: 'enabled',
    answer:
      'Cluster quorum is healthy across 3 nodes. Pending tier-2 decommission card card-001 awaits review.',
    model_used: 'gpt-4o-mini',
    escalated_to_deep: false,
    steps_taken: 1,
    audit_seq: 42,
    decision_status: 'advisory',
    suggested_prompts: [
      'Check cluster health and quorum status',
      'Inspect pending prescriptions',
      'Summarize recent scrub metrics',
    ],
  });
  const harnessEntrySource = `
import * as React from 'react';
import { createRoot } from 'react-dom/client';
import '@/styles/globals.css';
import { PilotWidget } from '@/components/pilot/PilotWidget';
import { NotificationProvider, useNotifications } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { TooltipProvider } from '@/components/ui/tooltip';
import { CONFIGURED_AUTOPILOT_STATUS } from '@/__tests__/fixtures';

const rectOf = (el) => el.getBoundingClientRect().toJSON();
const frame = () => new Promise(requestAnimationFrame);
async function settled() {
  for (let i = 0; i < 4; i += 1) await frame();
  await Promise.allSettled(document.getAnimations().map((animation) => animation.finished));
  for (let i = 0; i < 4; i += 1) await frame();
}
/** Whether a press on its middle reaches it. */
function free(el) {
  const { left, top, width, height } = el.getBoundingClientRect();
  return el.contains(document.elementFromPoint(left + width / 2, top + height / 2));
}

function HarnessApp() {
  const [open, setOpen] = React.useState(false);
  const [rows, setRows] = React.useState(2);
  const api = useNotifications();
  React.useEffect(() => {
    window.__dockHarness = {
      waitForLayout: settled,
      async run(change) {
        change({ ...api, setOpen, setRows });
        await settled();
      },
      measure() {
        const stack = document.querySelector('.dock-notifications');
        const panel = document.querySelector('.dock-panel');
        const line = stack.querySelector(':scope > button');
        return {
          viewport: { width: innerWidth, height: innerHeight },
          stack: rectOf(stack),
          line: stack.querySelector('[data-notify-id]') ? null : line.textContent,
          cards: [...stack.querySelectorAll('[data-notify-id]')].map((card) => ({
            title: card.ariaLabel,
            rect: rectOf(card),
            timer: card.dataset.notifyTimer ?? null,
            free: free(card.querySelector('button:last-of-type')),
          })),
          panel: panel && rectOf(panel),
          controls: [...(panel ?? document).querySelectorAll('button:enabled, input')]
            .filter((el) => !stack.contains(el) && el.checkVisibility() && !el.closest('.dock-panel-prescriptions'))
            .map((el) => ({ name: el.ariaLabel ?? el.textContent, rect: rectOf(el), free: free(el) })),
        };
      },
    };
  }, [api]);

  return (
    <>
      <main className="bg-bg p-4 pb-[calc(3rem+var(--dock-room,0px))] text-ink">
        {Array.from({ length: rows }, (_, row) => (
          <div key={row} className="flex justify-end py-2">
            <Button>Row {row}</Button>
          </div>
        ))}
      </main>
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
        activeViewLabel="Overview"
        attachedTarget={{ kind: 'micro_store', id: 'device-00', summary: 'Micro-Store device-00' }}
        open={open}
        onOpenChange={setOpen}
        onClearAttachedTarget={() => {}}
        onAfterAction={() => {}}
        csrfToken="csrf-browser-test"
        locale="en"
      />
    </>
  );
}

createRoot(document.getElementById('root')).render(
  <TooltipProvider>
    <NotificationProvider>
      <HarnessApp />
    </NotificationProvider>
  </TooltipProvider>,
);
`;

  return {
    name: 'gamja-dock-browser-harness',
    resolveId(id) {
      if (id === HARNESS_MODULE_ID || id === HARNESS_VIRTUAL_ID) {
        return HARNESS_VIRTUAL_ID;
      }
      return null;
    },
    load(id) {
      if (id === HARNESS_VIRTUAL_ID) {
        return harnessEntrySource;
      }
      return null;
    },
    configureServer(server) {
      type DevReq = { url?: string };
      type DevRes = {
        statusCode: number;
        setHeader(name: string, value: string): void;
        end(body: string): void;
      };
      server.middlewares.use(async (req, res, next) => {
        const devReq = req as unknown as DevReq;
        const devRes = res as unknown as DevRes;
        const cleanUrl = (devReq.url ?? '').split('?')[0];
        if (cleanUrl === HARNESS_HTML_PATH) {
          const rawHtml = `<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" /></head><body><div id="root"></div><script type="module" src="${HARNESS_MODULE_ID}"></script></body></html>`;
          const html = await server.transformIndexHtml(HARNESS_HTML_PATH, rawHtml);
          devRes.statusCode = 200;
          devRes.setHeader('content-type', 'text/html; charset=utf-8');
          devRes.end(html);
          return;
        }
        if (cleanUrl === '/console/api/autopilot/prescriptions') {
          devRes.statusCode = 200;
          devRes.setHeader('content-type', 'application/json');
          devRes.end(prescriptionsPayload);
          return;
        }
        if (cleanUrl === '/console/api/autopilot/ask') {
          devRes.statusCode = 200;
          devRes.setHeader('content-type', 'application/json');
          devRes.end(askPayload);
          return;
        }
        next();
      });
    },
  };
}

function spawnChrome(userDataDir: string): ChildProcess {
  return spawn(
    findChromiumBinary(),
    [
      '--headless=new',
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-gpu',
      '--disable-breakpad',
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-sync',
      '--password-store=basic',
      '--use-mock-keychain',
      '--disable-background-timer-throttling',
      '--disable-renderer-backgrounding',
      '--disable-extensions',
      '--no-first-run',
      '--no-default-browser-check',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      '--no-startup-window',
    ],
    // Give this disposable browser and its helpers a test-owned process group.
    {
      detached: true,
      stdio: ['ignore', 'ignore', 'pipe'],
      // A hosted Linux runner has no desktop session. Avoid D-Bus
      // autolaunch and desktop portal discovery during headless startup.
      env: process.platform === 'linux' ? {
        ...process.env,
        DBUS_SESSION_BUS_ADDRESS: 'unix:path=/dev/null',
        NO_AT_BRIDGE: '1',
      } : process.env,
    },
  );
}

function signalChromeGroup(pid: number, signal: 'SIGKILL' | 0): boolean {
  try {
    process.kill(-pid, signal);
    return true;
  } catch (err) {
    if (err instanceof Error && 'code' in err && err.code === 'ESRCH') return false;
    throw err;
  }
}

async function reapChromeProfile(
  userDataDir: string,
  chrome: ChildProcess | undefined,
  closed: Promise<void> | undefined,
): Promise<void> {
  const pid = chrome?.pid;
  if (pid !== undefined) signalChromeGroup(pid, 'SIGKILL');
  // Even an asynchronous spawn failure emits close. Helpers that closed their
  // inherited pipes can still be awaiting reaping after the leader closes.
  await closed;
  if (pid !== undefined) {
    // Spend the former rmSync backoff budget (100 + ... + 500 ms) on group
    // disappearance. Signal 0 only observes membership. Never repeat the kill.
    const deadline = performance.now() + 1_500;
    while (signalChromeGroup(pid, 0)) {
      if (performance.now() >= deadline) throw new Error(`Chrome process group ${pid} still exists`);
      await setImmediate();
    }
  }
  rmSync(userDataDir, { recursive: true, force: true });
}

type DevToolsSocket = EventTarget & Pick<WebSocket, 'readyState' | 'send' | 'close'>;
type ConnectDevTools = (chrome: ChildProcess) => Promise<DevToolsSocket>;

class HeadlessChromeSession {
  private stage = 'waiting for DevToolsActivePort';
  private stderr = '';
  private chrome?: ChildProcess;
  private closed?: Promise<void>;
  private ws?: DevToolsSocket;
  private readonly stopped = new AbortController();
  private sessionId = '';
  private nextCommandId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (err: Error) => void }
  >();
  private pageLoaded?: () => void;
  private readonly pageErrors: string[] = [];

  private constructor(private readonly userDataDir: string) {}

  private listen(ws: DevToolsSocket) {
    ws.addEventListener('message', (event) => {
      const payload = JSON.parse(String((event as MessageEvent).data)) as {
        id?: number;
        method?: string;
        params?: unknown;
        result?: unknown;
        error?: { message: string };
      };
      if (typeof payload.id === 'number') {
        const waiter = this.pending.get(payload.id);
        if (!waiter) return;
        this.pending.delete(payload.id);
        if (payload.error) {
          waiter.reject(new Error(payload.error.message));
        } else {
          waiter.resolve(payload.result);
        }
        return;
      }
      if (payload.method === 'Runtime.exceptionThrown') {
        const details = (
          payload.params as {
            exceptionDetails?: { text?: string; exception?: { description?: string } };
          }
        )?.exceptionDetails;
        this.pageErrors.push(details?.exception?.description ?? details?.text ?? 'Unknown page error');
      }
      if (payload.method === 'Page.loadEventFired') this.pageLoaded?.();
    });
    const disconnected = () => {
      const error = new Error('Chrome DevTools WebSocket disconnected');
      this.stopped.abort(error);
      this.rejectPending(error);
    };
    ws.addEventListener('close', disconnected);
    ws.addEventListener('error', disconnected);
  }

  static async launch(
    url: string,
    startChrome = spawnChrome,
    timeoutMs = 25_000,
    connect?: ConnectDevTools,
  ): Promise<HeadlessChromeSession> {
    // Own the profile, process and socket before any asynchronous startup step.
    const session = new HeadlessChromeSession(mkdtempSync(join(tmpdir(), 'gamja-dock-chrome-')));
    const signal = session.stopped.signal;
    const timer = setTimeout(
      () => session.stopped.abort(new Error('Timed out starting Chrome browser session')),
      timeoutMs,
    );
    try {
      const stopped = new Promise<never>((_, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
      await Promise.race([session.start(url, startChrome, connect), stopped]);
      return session;
    } catch (err) {
      const pageErrorText = session.pageErrors.length
        ? `\nBrowser exceptions:\n${session.pageErrors.join('\n')}`
        : '';
      const chrome = session.chrome;
      const wasRunning = chrome?.pid && chrome.exitCode === null && chrome.signalCode === null;
      const stage = session.stage + (wasRunning ? ', running before cleanup' : '');
      const failure = () => {
        const stderr = session.stderr.trim().split('\n')
          .filter(line => !/dbus\//i.test(line)).slice(-10).join('\n');
        const status = chrome
          ? `\nChrome (${stage}): exit code=${chrome.exitCode}, signal=${chrome.signalCode}\n${stderr}`
          : '';
        return new Error(`${err instanceof Error ? err.message : String(err)}${pageErrorText}${status}`, { cause: err });
      };
      try {
        await session.close();
      } catch (cleanupError) {
        throw new AggregateError([failure(), cleanupError], 'Chrome startup and cleanup failed');
      }
      throw failure();
    } finally {
      clearTimeout(timer);
    }
  }

  private async waitForEndpoint(): Promise<string> {
    const signal = this.stopped.signal;
    const path = join(this.userDataDir, 'DevToolsActivePort');
    // With port 0 Chrome publishes the port and browser path in its profile
    // even when the launcher suppresses the stderr banner. Poll with an
    // abortable backoff so omitted or coalesced fs.watch events cannot stall
    // startup while exit, cancellation and the launch deadline still stop immediately.
    for (let waitMs = 10; ; waitMs = Math.min(waitMs * 2, 50)) {
      signal.throwIfAborted();
      try {
        const [port, route] = readFileSync(path, 'utf8').trim().split(/\r?\n/);
        if (/^\d+$/.test(port) && /^\/devtools\/browser\/[\da-f-]{36}$/i.test(route)) {
          return `ws://127.0.0.1:${port}${route}`;
        }
      } catch (err) {
        if (!(err instanceof Error && 'code' in err && err.code === 'ENOENT')) throw err;
      }
      try {
        await delay(waitMs, undefined, { signal });
      } catch (err) {
        signal.throwIfAborted();
        throw err;
      }
    }
  }

  private async connectDevTools(): Promise<WebSocket> {
    const wsUrl = await this.waitForEndpoint();
    this.stage = 'opening DevTools WebSocket';
    this.stopped.signal.throwIfAborted();
    const ws = new WebSocket(wsUrl);
    this.ws = ws;
    await new Promise<void>((resolveWs, rejectWs) => {
      ws.addEventListener('open', () => resolveWs(), { once: true });
      ws.addEventListener(
        'error',
        () => rejectWs(new Error(`Failed to open Chrome DevTools WebSocket at ${wsUrl}`)),
        { once: true },
      );
      ws.addEventListener('close', () => rejectWs(new Error('Chrome DevTools WebSocket closed before opening')), {
        once: true,
      });
    });
    return ws;
  }

  private async start(
    url: string,
    startChrome: typeof spawnChrome,
    connect?: ConnectDevTools,
  ): Promise<void> {
    const chrome = startChrome(this.userDataDir);
    this.chrome = chrome;
    // Observe close from spawn: unlike exit, it also waits for the stdio pipes to close.
    this.closed = new Promise<void>((resolveClose) => chrome.once('close', () => resolveClose()));

    chrome.once('error', (err) => this.stopped.abort(err));
    chrome.once('exit', () => this.stopped.abort(new Error('Chrome exited prematurely')));
    chrome.stderr?.setEncoding('utf8').on('data', (chunk: string) => {
      this.stderr = (this.stderr + chunk).slice(-64 * 1024);
    });

    const ws = connect ? await connect(chrome) : await this.connectDevTools();
    this.ws = ws;
    this.stopped.signal.throwIfAborted();
    this.listen(ws);

    // Confirm browser-level CDP readiness before asking Chrome to create a renderer.
    await this.send('Browser.getVersion');
    const { targetId } = (await this.send('Target.createTarget', { url: 'about:blank' })) as { targetId: string };
    const { sessionId } = (await this.send('Target.attachToTarget', {
      targetId,
      flatten: true,
    })) as { sessionId: string };
    this.sessionId = sessionId;

    await this.sendToPage('Page.enable');
    await this.sendToPage('Runtime.enable');
    await this.setViewport(1280, 800);

    await Promise.all([
      this.waitForPageLoad(),
      this.sendToPage('Page.navigate', { url }),
    ]);

    await this.evaluate(`
        new Promise((resolve, reject) => {
          const started = Date.now();
          const check = () => {
            if (window.__dockHarness) {
              window.__dockHarness.waitForLayout().then(resolve, reject);
              return;
            }
            if (Date.now() - started > 15000) {
              reject(new Error('Timed out waiting for __dockHarness to mount'));
              return;
            }
            setTimeout(check, 25);
          };
          check();
        })
    `);
  }

  private waitForPageLoad(): Promise<void> {
    const signal = this.stopped.signal;
    signal.throwIfAborted();
    return new Promise<void>((resolveLoad, rejectLoad) => {
      const cleanup = () => {
        clearTimeout(timer);
        signal.removeEventListener('abort', abort);
        this.pageLoaded = undefined;
      };
      const abort = () => {
        cleanup();
        rejectLoad(signal.reason);
      };
      const timer = setTimeout(() => {
        cleanup();
        rejectLoad(new Error('Timed out waiting for CDP event Page.loadEventFired'));
      }, 20_000);
      this.pageLoaded = () => {
        cleanup();
        resolveLoad();
      };
      signal.addEventListener('abort', abort, { once: true });
    });
  }

  private send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<unknown> {
    const ws = this.ws;
    if (this.stopped.signal.aborted || ws?.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error('Chrome DevTools WebSocket is not open'));
    }
    this.stage = method;
    const id = this.nextCommandId++;
    const body: Record<string, unknown> = { id, method, params };
    if (sessionId) {
      body.sessionId = sessionId;
    }
    return new Promise((resolveCmd, rejectCmd) => {
      this.pending.set(id, { resolve: resolveCmd, reject: rejectCmd });
      try {
        ws.send(JSON.stringify(body));
      } catch (err) {
        this.pending.delete(id);
        rejectCmd(err);
      }
    });
  }

  private sendToPage(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    return this.send(method, params, this.sessionId);
  }

  async setViewport(width: number, height: number): Promise<void> {
    await this.sendToPage('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: width < 500,
    });
    await this.evaluate('window.__dockHarness ? window.__dockHarness.waitForLayout() : Promise.resolve()');
  }

  async evaluate<T>(expression: string): Promise<T> {
    const result = (await this.sendToPage('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    })) as {
      result?: { value?: T };
      exceptionDetails?: { text: string; exception?: { description?: string } };
    };
    if (result.exceptionDetails) {
      throw new Error(
        result.exceptionDetails.exception?.description ?? result.exceptionDetails.text,
      );
    }
    return result.result?.value as T;
  }

  private rejectPending(error: Error) {
    for (const waiter of this.pending.values()) {
      waiter.reject(error);
    }
    this.pending.clear();
  }

  async close(): Promise<void> {
    const error = new Error('Chrome session closed');
    this.stopped.abort(error);
    this.rejectPending(error);
    try {
      if (this.ws?.readyState === WebSocket.OPEN || this.ws?.readyState === WebSocket.CONNECTING) {
        this.ws.close();
      }
    } finally {
      await reapChromeProfile(this.userDataDir, this.chrome, this.closed);
    }
  }
}

function expectInside(child: RectBox, parent: RectBox, label: string, tolerance = 1) {
  expect(child.width, `${label} width`).toBeGreaterThan(0);
  expect(child.height, `${label} height`).toBeGreaterThan(0);
  expect(child.left, `${label} left inside parent`).toBeGreaterThanOrEqual(parent.left - tolerance);
  expect(child.right, `${label} right inside parent`).toBeLessThanOrEqual(parent.right + tolerance);
  expect(child.top, `${label} top inside parent`).toBeGreaterThanOrEqual(parent.top - tolerance);
  expect(child.bottom, `${label} bottom inside parent`).toBeLessThanOrEqual(
    parent.bottom + tolerance,
  );
}

function expectInsideViewport(box: RectBox, vw: number, vh: number, label: string) {
  expectInside(box, { top: 0, left: 0, right: vw, bottom: vh, width: vw, height: vh }, label);
}

const apart = (a: RectBox, b: RectBox) =>
  a.right <= b.left || a.left >= b.right || a.bottom <= b.top || a.top >= b.bottom;

class NavigationRejectingSocket extends EventTarget implements DevToolsSocket {
  readonly readyState = WebSocket.OPEN;
  private ready = false;

  send(data: string) {
    const { id, method, sessionId, params } = JSON.parse(data);
    switch (method) {
      case 'Browser.getVersion':
        this.ready = true;
        return this.respond({ id, result: {} });
      case 'Target.createTarget':
        expect(this.ready).toBe(true);
        expect(params).toEqual({ url: 'about:blank' });
        return this.respond({ id, result: { targetId: 'target' } });
      case 'Target.attachToTarget':
        expect(params.targetId).toBe('target');
        return this.respond({ id, result: { sessionId: 'attached' } });
      case 'Page.navigate':
        expect(sessionId).toBe('attached');
        expect(params.url).toBe('not a valid URL');
        return this.respond({ id, error: { message: 'Cannot navigate to invalid URL' } });
      default:
        return this.respond({ id, result: {} });
    }
  }

  private respond(payload: unknown) {
    this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(payload) }));
  }

  close() {
    this.dispatchEvent(new Event('close'));
  }
}

async function expectFailedLaunch(options: {
  startChrome: typeof spawnChrome;
  error: RegExp;
  timeout?: number;
  connect?: ConnectDevTools;
  url?: string;
  expectGroupGone?: boolean;
}) {
  let profile: string | undefined;
  let chrome: ChildProcess | undefined;
  let closed: Promise<void> | undefined;
  let didClose = false;
  const trackedSpawn = (userDataDir: string) => {
    profile = userDataDir;
    const child = options.startChrome(userDataDir);
    chrome = child;
    closed = new Promise<void>((resolveClose) => {
      child.once('close', () => {
        didClose = true;
        resolveClose();
      });
    });
    return child;
  };
  try {
    await expect(
      HeadlessChromeSession.launch(options.url ?? 'about:blank', trackedSpawn, options.timeout, options.connect),
    ).rejects.toThrow(options.error);
    expect(profile).toBeDefined();
    if (chrome) expect(didClose).toBe(true);
    if (options.expectGroupGone) {
      expect(chrome?.pid).toBeDefined();
      expect(() => process.kill(-chrome!.pid!, 0)).toThrow(expect.objectContaining({ code: 'ESRCH' }));
    }
    expect(existsSync(profile!)).toBe(false);
  } finally {
    // Verify cleanup before repairing a failed fixture; use the same teardown path.
    if (profile && (existsSync(profile) || (chrome && !didClose))) {
      await reapChromeProfile(profile, chrome, closed);
    }
  }
}

describe('Chrome browser harness startup cleanup', () => {
  it.each([
    ['no endpoint', '', /Timed out starting Chrome browser session[\s\S]*running before cleanup.*signal=SIGKILL/],
    ['invalid endpoint', '1234\n/devtools/browser/invalid', /Timed out starting Chrome browser session/],
  ] as const)('reaps the test-owned group and removes its profile with %s', async (_, endpoint, error) => {
    await expectFailedLaunch({
      startChrome: (profile) => spawn(process.execPath, ['-e', `
        if (process.argv[2]) require('node:fs').writeFileSync(process.argv[1], process.argv[2]);
        setTimeout(() => {}, 10_000);
      `, join(profile, 'DevToolsActivePort'), endpoint], {
        detached: true,
        stdio: ['ignore', 'ignore', 'pipe'],
      }),
      error,
      timeout: 500,
      expectGroupGone: true,
    });
  });

  it('reports the exit status and last stderr lines without D-Bus noise', async () => {
    await expectFailedLaunch({
      startChrome: () => spawn(process.execPath, ['-e', `
        console.error('startup failed');
        console.error('[123:ERROR:dbus/bus.cc:405] Failed to connect to the bus');
        console.error('profile unavailable');
        process.exitCode = 17;
      `], { detached: true, stdio: ['ignore', 'ignore', 'pipe'] }),
      error: /Chrome exited prematurely[\s\S]*exit code=17, signal=null\nstartup failed\nprofile unavailable$/,
      expectGroupGone: true,
    });
  });

  it.each([
    ['without a DevTools stderr banner', `
      console.error('dbus unavailable');
      fs.writeFileSync(p, endpoint);
    `],
    ['after delayed publication', `
      setTimeout(() => fs.writeFileSync(p, endpoint), 60);
    `],
    ['after partial then complete content', `
      fs.writeFileSync(p, '9\\n/devtools/browser/partial');
      setTimeout(() => fs.writeFileSync(p, endpoint), 40);
    `],
  ] as const)('discovers the profile endpoint %s', async (_, publish) => {
    await expectFailedLaunch({
      startChrome: (profile) => spawn(process.execPath, ['-e', `
        const fs = require('node:fs');
        const [p, endpoint] = process.argv.slice(1);
        ${publish}
        setTimeout(() => {}, 10_000);
      `, join(profile, 'DevToolsActivePort'), '0\n/devtools/browser/12345678-1234-1234-1234-123456789abc'], {
        detached: true,
        stdio: ['ignore', 'ignore', 'pipe'],
      }),
      timeout: 5_000,
      expectGroupGone: true,
      error: /Failed to open Chrome DevTools WebSocket at ws:\/\/127\.0\.0\.1:0\/devtools\/browser\/12345678-1234-1234-1234-123456789abc/,
    });
  }, 10_000);

  it('removes the profile even when spawning Chrome fails', async () => {
    await expectFailedLaunch({
      startChrome: (profile) => spawn(join(profile, 'missing-chromium'), [], {
        detached: true,
        stdio: ['ignore', 'ignore', 'pipe'],
      }),
      error: /ENOENT/,
    });
  });

  it('removes the profile when process creation throws synchronously', async () => {
    await expectFailedLaunch({
      startChrome: () => { throw new Error('Process creation failed'); },
      error: /Process creation failed/,
    });
  });

  it('reaps Chrome and removes its profile when CDP navigation rejects after attachment', async () => {
    await expectFailedLaunch({
      startChrome: spawnChrome,
      // Keep real process ownership but drive CDP without waiting for Chrome's endpoint.
      connect: async (chrome) => {
        await once(chrome, 'spawn');
        return new NavigationRejectingSocket();
      },
      url: 'not a valid URL',
      expectGroupGone: true,
      error: /Cannot navigate to invalid URL/,
    });
  }, 30_000);
});

describe('Notification dock & Pilot rendered browser layout (#1327)', () => {
  let server: ViteDevServer;
  let browser: HeadlessChromeSession;

  beforeAll(async () => {
    server = await createServer({
      root: WEB_ROOT,
      configFile: false,
      logLevel: 'silent',
      plugins: [react(), tailwindcss(), createHarnessPlugin()],
      resolve: {
        alias: WEB_ALIASES,
      },
      server: {
        host: '127.0.0.1',
        port: 0,
        strictPort: false,
      },
    });
    await server.listen();
    const resolvedUrl = server.resolvedUrls?.local[0];
    if (!resolvedUrl) {
      throw new Error('Vite test server failed to bind a local URL');
    }
    browser = await HeadlessChromeSession.launch(`${resolvedUrl.replace(/\/$/, '')}${HARNESS_HTML_PATH}`);
  }, 40_000);

  afterAll(async () => {
    try {
      await browser?.close();
    } finally {
      await server?.close();
    }
  });

  const run = (change: string) => browser.evaluate(`window.__dockHarness.run((stack) => { ${change} })`);
  const measure = async () => {
    const layout = await browser.evaluate<Layout>('window.__dockHarness.measure()');
    expectInsideViewport(layout.stack, layout.viewport.width, layout.viewport.height, 'stack');
    return layout;
  };
  const FOUR_ERRORS = `for (const target of ['a', 'b', 'c', 'd']) {
    stack.failed({ action: 'Drain node', target }, new Error('quorum '.repeat(60)));
  }`;
  const start = async (width: number, height: number, change: string) => {
    await browser.setViewport(width, height);
    await browser.evaluate('window.__dockHarness.waitForLayout(scrollTo(0, 0))');
    await run(change);
  };
  // Leaves nothing for the next test.
  afterEach(async () => {
    await run('stack.setOpen(false); stack.setRows(2)');
    for (;;) {
      const left = await browser.evaluate<boolean>(`(() => {
        const button = document.querySelector('[aria-label="Dismiss notification"]') ?? document.querySelector('.dock-notifications > button');
        button?.click();
        return Boolean(button);
      })()`);
      if (!left) break;
      await browser.evaluate('window.__dockHarness.waitForLayout()');
    }
  }, 20_000);

  it.each([
    [360, 640, 'below'],
    [900, 480, 'beside'],
    [1280, 800, 'beside'],
  ])('covers no control of the open Pilot at %ix%i and stands %s it', async (width, height, where) => {
    await start(width, height, `stack.setOpen(true); ${FOUR_ERRORS}`);
    const { panel, stack, line, controls, cards } = await measure();
    expect(apart(stack, panel!)).toBe(true);
    if (where === 'beside') {
      expect(stack.right).toBeLessThan(panel!.left);
      expect(cards.at(-1)).toMatchObject({ title: 'Drain node: failed', free: true });
    } else {
      expect(stack.top).toBeGreaterThan(panel!.bottom);
      expect(line).toBe('Drain node: failed4 messages');
    }
    expect(controls.length).toBeGreaterThan(5);
    for (const { name, rect, free } of controls) {
      expectInside(rect, panel!, name);
      expect(free, name).toBe(true);
    }
  }, 20_000);

  it('lets a page be scrolled until its last button is free, and folds where nothing scrolls', async () => {
    await start(1280, 800, `stack.setRows(30); ${FOUR_ERRORS}`);
    expect((await measure()).controls.some(({ free }) => !free)).toBe(true);
    await browser.evaluate('window.__dockHarness.waitForLayout(scrollTo(0, 1e6))');
    const end = await measure();
    expect(end.cards).toHaveLength(4);
    expect(end.controls.find(({ name }) => name === 'Row 29')).toMatchObject({ free: true });

    await start(1280, 800, 'stack.setRows(14)');
    const short = await measure();
    expect(short.line).toContain('4 messages');
    expect(short.controls.filter(({ name, free }) => name.startsWith('Row') && !free)).toEqual([]);
  }, 20_000);

  it('runs the time of a message only while it is shown', async () => {
    await start(1280, 800, `stack.done({ action: 'Save rules' }); ${FOUR_ERRORS}`);
    await new Promise((resolveWait) => setTimeout(resolveWait, 4500));
    const titles = async () => (await measure()).cards.map(({ title, timer }) => [title, timer]);
    expect(await titles()).toEqual(Array(4).fill(['Drain node: failed', null]));
    await browser.evaluate(`window.__dockHarness.waitForLayout(document.querySelector('[aria-label="Dismiss notification"]').click())`);
    expect((await titles())[0]).toEqual(['Save rules: done', 'running']);
  }, 20_000);
});
