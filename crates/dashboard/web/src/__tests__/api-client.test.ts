import { afterEach, beforeEach, describe, expect, expectTypeOf, it, vi } from 'vitest';
import {
  ApiError,
  RequestTimeoutError,
  askAutopilot,
  buildBranchHeaders,
  classifyLoadError,
  createUserRepository,
  fetchJson,
  getAuditLog,
  getCatalog,
  getHookDlq,
  getOutboxEvents,
  getOpsDoctor,
  getOpsTelemetry,
  getUserWebhookDlq,
  jsonPost,
  jsonPut,
  listAdminAutoRag,
  listFiles,
  listAdminBranches,
  listAdminProjections,
  listRdbCollections,
  listRdbContainers,
  listUserAutoRag,
  listUserProjections,
  logout,
  putUserTableItem,
  renameUserFile,
  request,
  sendUploadPart,
  subscribeOutboxStream,
  testHook,
  testUserWebhook,
  uploadCommand,
  uploadFile,
} from '@/lib/api';
import { replayDenial } from '@/lib/api/denials';
import { storageListWireResponse } from './storageListWireFixture';

function makeJsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: vi.fn().mockResolvedValue(body),
    text: vi.fn().mockResolvedValue(typeof body === 'string' ? body : JSON.stringify(body)),
  } as unknown as Response;
}

describe('lib/api/client.ts & endpoint wrappers', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.clearAllMocks();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('keeps zero telemetry and failed checks and rejects incomplete operations reports', async () => {
    const telemetry = {
      captured_at_ms: 0, window: '5m', total_nodes: 0, healthy_nodes: 0,
      degraded_nodes: 0, total_capacity_bytes: 0, used_capacity_bytes: 0,
      total_iops: 0, total_bandwidth_bps: 0, p99_latency_us: 0, nodes: [], p99_ms: 3.5,
    };
    const retiredTelemetry = { ...telemetry, window: 'five_min' };
    const doctor = {
      generated_at_ms: 0, overall: 'fail', passed: 0, warned: 0, failed: 1,
      checks: [{ id: 'disk', category: 'storage', status: 'fail', summary: 'offline' }],
    };
    fetchMock.mockResolvedValueOnce(makeJsonResponse(telemetry))
      .mockResolvedValueOnce(makeJsonResponse(doctor))
      .mockResolvedValueOnce(makeJsonResponse(retiredTelemetry))
      .mockResolvedValueOnce(makeJsonResponse({ nodes: [] }))
      .mockResolvedValueOnce(makeJsonResponse({ overall: 'pass' }));
    await expect(getOpsTelemetry('5m')).resolves.toEqual(telemetry);
    await expect(getOpsDoctor()).resolves.toEqual(doctor);
    await expect(getOpsTelemetry('5m')).rejects.toThrow('Invalid telemetry summary');
    await expect(getOpsTelemetry()).rejects.toThrow('Invalid telemetry summary');
    await expect(getOpsDoctor()).rejects.toThrow('Invalid doctor report');
  });

  it('constructs ApiError with default and custom messages', () => {
    const defErr = new ApiError(502);
    expect(defErr).toBeInstanceOf(Error);
    expect(defErr.name).toBe('ApiError');
    expect(defErr.status).toBe(502);
    expect(defErr.message).toBe('Request failed (502)');

    const customErr = new ApiError(403, 'Forbidden bucket');
    expect(customErr.status).toBe(403);
    expect(customErr.message).toBe('Forbidden bucket');
  });

  it('buildBranchHeaders omits main/blank branches and invalid asOfMs, and floors positive asOfMs', () => {
    expect(buildBranchHeaders()).toEqual({});
    expect(buildBranchHeaders('main', 0)).toEqual({});
    expect(buildBranchHeaders('  main  ', -50)).toEqual({});
    expect(buildBranchHeaders('   ', Number.NaN)).toEqual({});
    expect(buildBranchHeaders('feature-branch', 1700000000123.9)).toEqual({
      'x-gamja-branch': 'feature-branch',
      'x-gamja-as-of': '1700000000123',
    });
  });

  it('maps non-2xx HTTP statuses to ApiError and handles 204 No Content & text responses', async () => {
    fetchMock.mockResolvedValueOnce(makeJsonResponse({}, 401));
    await expect(fetchJson('/auth/session')).rejects.toMatchObject({
      name: 'ApiError',
      status: 401,
    });

    fetchMock.mockResolvedValueOnce(makeJsonResponse({}, 500));
    await expect(fetchJson('/console/api/snapshot')).rejects.toMatchObject({
      name: 'ApiError',
      status: 500,
    });

    fetchMock.mockResolvedValueOnce(makeJsonResponse(null, 204));
    expect(await request('/auth/logout', { method: 'POST' })).toBeNull();

    fetchMock.mockResolvedValueOnce(makeJsonResponse('plain-ok', 200));
    expect(await request<string>('/health', { responseType: 'text' })).toBe('plain-ok');
  });

  it('propagates malformed JSON parsing errors from response.json()', async () => {
    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: vi.fn().mockRejectedValue(new SyntaxError('Unexpected token < in JSON')),
      text: vi.fn(),
    } as unknown as Response);

    await expect(fetchJson('/console/api/broken')).rejects.toThrow('Unexpected token < in JSON');
  });

  it('aborts fetch when external AbortSignal is pre-aborted or aborted mid-flight', async () => {
    const preAborted = new AbortController();
    preAborted.abort(new DOMException('already aborted', 'AbortError'));

    fetchMock.mockImplementationOnce((_input, init) => {
      expect(init?.signal?.aborted).toBe(true);
      return Promise.reject(new DOMException('aborted', 'AbortError'));
    });

    await expect(fetchJson('/console/api/slow', { signal: preAborted.signal })).rejects.toBe(
      preAborted.signal.reason,
    );

    const liveController = new AbortController();
    let capturedSignal: AbortSignal | undefined;
    fetchMock.mockImplementationOnce((_input, init) => {
      capturedSignal = init?.signal ?? undefined;
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('mid-flight abort', 'AbortError'));
        });
      });
    });

    const pending = fetchJson('/console/api/in-flight', { signal: liveController.signal });
    expect(capturedSignal?.aborted).toBe(false);
    liveController.abort();
    expect(capturedSignal?.aborted).toBe(true);
    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
  });

  it.each([false, true])('preserves the first abort reason at the deadline (deadline first: %s)', async (deadlineFirst) => {
    vi.useFakeTimers();
    const external = new AbortController();
    let requestSignal: AbortSignal | null | undefined;
    fetchMock.mockImplementationOnce((_input, init) => {
      requestSignal = init?.signal;
      return new Promise((_resolve, reject) => {
        requestSignal?.addEventListener('abort', () => {
          reject(new DOMException('fetch aborted', 'AbortError'));
        }, { once: true });
      });
    });

    const result = fetchJson('/console/api/hang', {
      timeoutMs: 250,
      signal: external.signal,
    }).catch((err: unknown) => err);
    await vi.advanceTimersByTimeAsync(249);
    expect(requestSignal?.aborted).toBe(false);

    // Make both aborts occur before the rejection has reached the request catch.
    if (deadlineFirst) vi.advanceTimersByTime(1);
    external.abort();
    if (!deadlineFirst) vi.advanceTimersByTime(1);

    const error = await result;
    if (deadlineFirst) {
      expect(error).toBeInstanceOf(RequestTimeoutError);
      expect(error).toHaveProperty('message', 'Request timed out after 250 ms');
      expect(classifyLoadError(error)).toBe('network');
    } else {
      expect(error).toBe(external.signal.reason);
      expect(error).toHaveProperty('name', 'AbortError');
    }
    expect(requestSignal?.reason).toBe(error);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each(['json', 'text'] as const)('reports a deadline during %s response body consumption', async (responseType) => {
    vi.useFakeTimers();
    const external = new AbortController();
    const readBody = vi.fn();
    fetchMock.mockImplementationOnce(async (_input, init) => {
      readBody.mockImplementation(() => new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          // Body readers can lose the custom abort reason.
          reject(new DOMException('body aborted', 'AbortError'));
        }, { once: true });
      }));
      return { ok: true, status: 200, [responseType]: readBody } as unknown as Response;
    });

    const pending = request('/console/api/slow-body', {
      responseType,
      timeoutMs: 250,
      signal: external.signal,
    });
    const assertion = expect(pending).rejects.toBeInstanceOf(RequestTimeoutError);
    await vi.advanceTimersByTimeAsync(249);
    expect(readBody).toHaveBeenCalledOnce();
    expect(external.signal.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    await assertion;
    expect(external.signal.aborted).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('jsonPost and jsonPut attach Content-Type, X-CSRF-Token, branch headers, and JSON body', async () => {
    fetchMock.mockResolvedValue(makeJsonResponse({ ok: true }));

    await jsonPost(
      '/console/api/items',
      { id: 1 },
      'csrf-1',
      { branchName: 'dev', asOfMs: 12345.7, headers: { 'X-Custom': 'yes' } },
    );
    expect(fetchMock).toHaveBeenCalledWith(
      '/console/api/items',
      expect.objectContaining({
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        body: '{"id":1}',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': 'csrf-1',
          'X-Custom': 'yes',
          'x-gamja-branch': 'dev',
          'x-gamja-as-of': '12345',
        },
      }),
    );

    await jsonPut('/console/api/config', { enabled: true }, 'csrf-2');
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/console/api/config',
      expect.objectContaining({
        method: 'PUT',
        body: '{"enabled":true}',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': 'csrf-2',
        },
      }),
    );
  });

  describe('typed user routes', () => {
    const csrf = 'csrf-user';
    const options = { branchName: 'field-trial' };
    const rename = { share: 'survey', path: 'plot.csv', target: '2026/plot.csv', version: 'v2' };
    const repository = 'agronomy/pollen-index';

    describe.each([
      {
        path: 'files/rename',
        body: rename,
        send: () => renameUserFile(rename, csrf, options),
      },
      {
        path: 'registry/repositories',
        body: { repository },
        send: () => createUserRepository(repository, csrf, options),
      },
    ])('$path', ({ path, body, send }) => {
      it.each([200, 401, 403, 404, 405])('dispatches once and preserves HTTP %i', async (status) => {
        const result = { ok: true };
        const error = { message: 'Original resource error', code: 'ResourceError', request_id: 'req-7' };
        fetchMock.mockResolvedValueOnce(Response.json(status === 200 ? result : error, { status }));

        if (status === 200) {
          await expect(send()).resolves.toEqual(result);
        } else {
          await expect(send()).rejects.toMatchObject({
            name: 'ApiError',
            status,
            message: error.message,
            code: error.code,
            requestId: error.request_id,
          });
        }
        expect(fetchMock).toHaveBeenCalledTimes(1);
        expect(fetchMock).toHaveBeenCalledWith(
          `/console/api/user/${path}`,
          expect.objectContaining({
            method: 'POST',
            credentials: 'same-origin',
            body: JSON.stringify(body),
            headers: expect.objectContaining({
              'X-CSRF-Token': csrf,
              'x-gamja-branch': options.branchName,
            }),
          }),
        );
      });
    });
  });

  it('tables API attaches time-travel fields and guards malformed Auto-RAG arrays', async () => {
    fetchMock.mockResolvedValueOnce(makeJsonResponse({ ok: true }));
    await putUserTableItem('docs', { pk: { N: '1' } }, 'csrf-t', { branchName: 'exp-1', asOfMs: 9999.8 });
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/console/api/user/tables/docs/items/put',
      expect.objectContaining({
        body: JSON.stringify({
          item: { pk: { N: '1' } },
          branch_name: 'exp-1',
          as_of_ms: 9999,
        }),
      }),
    );

    // Main branch and non-positive asOfMs are omitted from payload
    fetchMock.mockResolvedValueOnce(makeJsonResponse({ ok: true }));
    await putUserTableItem('docs', { pk: { N: '1' } }, 'csrf-t', { branchName: 'main', asOfMs: 0 });
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/console/api/user/tables/docs/items/put',
      expect.objectContaining({
        body: JSON.stringify({ item: { pk: { N: '1' } } }),
      }),
    );

    // Auto-RAG list retains the valid empty envelope and encodes bucket params.
    fetchMock.mockResolvedValueOnce(makeJsonResponse({ policies: [] }));
    expect(await listAdminAutoRag('ml-data')).toEqual([]);
    expect(fetchMock.mock.calls.at(-1)?.[0]).toBe('/console/api/admin/autorag?bucket=ml-data');

    fetchMock.mockResolvedValueOnce(makeJsonResponse({ policies: [] }));
    expect(await listUserAutoRag()).toEqual([]);
    expect(fetchMock.mock.calls.at(-1)?.[0]).toBe('/console/api/user/autorag');
  });

  it.each([
    [0, 400],
    [1, 200],
    [64, 200],
    [65, 400],
    [200, 400],
    [1.5, 400],
  ])('enforces the Rust listing wire contract for limit %s', (limit, status) => {
    const page = vi.fn(() => ({}));
    const response = storageListWireResponse(
      { method: 'POST', body: JSON.stringify({ limit }) },
      page,
    );
    expect(response.status).toBe(status);
    expect(page).toHaveBeenCalledTimes(status === 200 ? 1 : 0);
  });

  it('owns the object and file page size at the API boundary, including continuation requests', async () => {
    expectTypeOf<NonNullable<Parameters<typeof getCatalog>[0]>>().not.toHaveProperty('limit');
    expectTypeOf<Parameters<typeof listFiles>[0]>().not.toHaveProperty('limit');

    const cursor = 'opaque/cursor+==';
    const objectPage = { objects: [], next_cursor: cursor, can_upload: true };
    const filePage = { entries: [], next_cursor: cursor, can_mkdir: true };
    fetchMock.mockImplementation(async (path, init) =>
      storageListWireResponse(init, () =>
        path === '/console/api/user/catalog' ? objectPage : filePage,
      ),
    );

    // Extra fields on structurally typed objects must not overwrite the wire limit.
    for (const limit of [0, 1, 64, 65, 200, 1.5]) {
      const catalog = { bucket: 'b1', prefix: 'logs/', after: cursor, limit };
      const directory = { share: 's1', path: 'logs', after: cursor, limit };
      await expect(getCatalog(catalog, { csrf: 'csrf-c' })).resolves.toEqual(objectPage);
      expect(fetchMock).toHaveBeenLastCalledWith(
        '/console/api/user/catalog',
        expect.objectContaining({
          body: JSON.stringify({ bucket: 'b1', prefix: 'logs/', after: cursor, limit: 20, folders: true }),
        }),
      );
      await expect(listFiles(directory, { csrf: 'csrf-c' })).resolves.toEqual(filePage);
      expect(fetchMock).toHaveBeenLastCalledWith(
        '/console/api/user/files/list',
        expect.objectContaining({
          body: JSON.stringify({ share: 's1', path: 'logs', after: cursor, limit: 20 }),
        }),
      );
    }
  });

  it('storage APIs handle pagination params and empty list guards', async () => {
    // getCatalog GET vs POST pagination
    fetchMock.mockResolvedValueOnce(makeJsonResponse({ buckets: ['b1'], prefixes: [], objects: [] }));
    await getCatalog();
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/console/api/user/catalog',
      expect.not.objectContaining({ method: 'POST' }),
    );

    fetchMock.mockResolvedValueOnce(makeJsonResponse({ buckets: ['b1'], prefixes: [], objects: [] }));
    await getCatalog(
      { bucket: 'b1', prefix: 'logs/', after: 'logs/a.txt', folders: false },
      { csrf: 'csrf-c' },
    );
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/console/api/user/catalog',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          bucket: 'b1',
          prefix: 'logs/',
          after: 'logs/a.txt',
          limit: 20,
          folders: false,
        }),
      }),
    );

    // Branches & projections retain valid empty arrays and encode query params.
    fetchMock.mockResolvedValueOnce(makeJsonResponse({ branches: [] }));
    expect(await listAdminBranches({ kind: 'bucket', target: 'ml-data' })).toEqual([]);
    expect(fetchMock.mock.calls.at(-1)?.[0]).toBe(
      '/console/api/admin/branches?kind=bucket&target=ml-data',
    );



    fetchMock.mockResolvedValueOnce(makeJsonResponse({ projections: [] }));
    expect(await listAdminProjections('s3_bucket')).toEqual([]);
    expect(fetchMock.mock.calls.at(-1)?.[0]).toBe(
      '/console/api/admin/projections?source_kind=s3_bucket',
    );
  });

  it.each([
    { label: 'admin branches', field: 'branches', list: () => listAdminBranches() },
    { label: 'admin projections', field: 'projections', list: () => listAdminProjections() },
    { label: 'user projections', field: 'projections', list: () => listUserProjections() },
    { label: 'admin Auto-RAG', field: 'policies', list: () => listAdminAutoRag() },
    { label: 'user Auto-RAG', field: 'policies', list: () => listUserAutoRag() },
    { label: 'RDB containers', field: 'containers', list: () => listRdbContainers({ resource_arn: 'a', secret_arn: 's' }, 'c') },
    { label: 'RDB collections', field: 'collections', list: () => listRdbCollections({ resource_arn: 'a', secret_arn: 's', database: 'd' }, 'c') },
  ])('rejects malformed $label envelopes without losing valid list shapes', async ({ field, list }) => {
    for (const payload of [null, {}, { [field]: null }, { [field]: {} }, { [field]: 'invalid' }]) {
      fetchMock.mockResolvedValueOnce(makeJsonResponse(payload));
      const pending = list();
      await expect(pending).rejects.toThrow(`expected ${field} array`);
      expect(classifyLoadError(await pending.catch((error: unknown) => error))).toBe('unknown');
    }
    fetchMock.mockResolvedValueOnce(makeJsonResponse(null, 204));
    await expect(list()).rejects.toThrow(`expected ${field} array`);
    fetchMock.mockResolvedValueOnce(makeJsonResponse({ [field]: [] }));
    await expect(list()).resolves.toEqual([]);
    const rows = [{ id: 'row-1' }];
    fetchMock.mockResolvedValueOnce(makeJsonResponse({ [field]: rows }));
    await expect(list()).resolves.toEqual(rows);
    fetchMock.mockResolvedValueOnce(makeJsonResponse({}, 503));
    expect(classifyLoadError(await list().catch((error: unknown) => error))).toBe('unavailable');
  });

  it('encodes pagination query strings for outbox events and audit logs', async () => {
    fetchMock.mockResolvedValueOnce(makeJsonResponse({ events: [] }));
    await getOutboxEvents({ since_seq: 12, limit: 100 });
    expect(fetchMock.mock.calls.at(-1)?.[0]).toBe(
      '/console/api/events/outbox?since_seq=12&limit=100',
    );

    fetchMock.mockResolvedValueOnce(makeJsonResponse({ entries: [], head_seq: 0, head_hash: '' }));
    await getAuditLog({ after_seq: 5, limit: 20 });
    expect(fetchMock.mock.calls.at(-1)?.[0]).toBe(
      '/console/api/admin/audit?after_seq=5&limit=20',
    );
  });

  it('sends shared CSRF, webhook, and DLQ query contracts over the unified client', async () => {
    fetchMock.mockResolvedValueOnce(makeJsonResponse(null, 204));
    await logout('csrf-l');
    expect(fetchMock).toHaveBeenLastCalledWith('/auth/logout', expect.objectContaining({ method: 'POST', headers: { 'X-CSRF-Token': 'csrf-l' } }));
    fetchMock.mockResolvedValue(makeJsonResponse({ ok: true, entries: [] }));
    await replayDenial('req-1', 'csrf-d');
    expect(fetchMock).toHaveBeenLastCalledWith('/auth/v1/denials/req-1/replay', expect.objectContaining({ method: 'POST', headers: { 'X-CSRF-Token': 'csrf-d' } }));
    await testHook('h-1', 'csrf-h');
    expect(fetchMock).toHaveBeenLastCalledWith('/console/api/hooks/test', expect.objectContaining({ body: '{"hook_id":"h-1"}' }));
    await testUserWebhook('u-1', 'csrf-u');
    expect(fetchMock).toHaveBeenLastCalledWith('/console/api/user/webhooks/test', expect.objectContaining({ body: '{"hook_id":"u-1"}' }));
    await getHookDlq(undefined, 'cur/1');
    expect(fetchMock.mock.calls.at(-1)?.[0]).toBe('/console/api/hooks/dlq?cursor=cur%2F1');
    await getUserWebhookDlq();
    expect(fetchMock.mock.calls.at(-1)?.[0]).toBe('/console/api/user/webhooks/dlq');
  });

  it('askAutopilot serializes object context, trims string context, and omits blank context', async () => {
    fetchMock.mockResolvedValue(makeJsonResponse({ answer: 'ok', grounded: true }));

    await askAutopilot('why slow?', 'csrf-a', { kind: 'node', id: 'node-1', summary: 'high p99' });
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/console/api/autopilot/ask',
      expect.objectContaining({
        body: JSON.stringify({
          question: 'why slow?',
          context: JSON.stringify({ kind: 'node', id: 'node-1', summary: 'high p99' }),
        }),
      }),
    );

    await askAutopilot('check quorum', 'csrf-a', '   ');
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/console/api/autopilot/ask',
      expect.objectContaining({
        body: JSON.stringify({ question: 'check quorum' }),
      }),
    );
  });

  it('subscribeOutboxStream parses valid frames, ignores malformed JSON, and handles missing EventSource', () => {
    vi.stubGlobal('EventSource', undefined);
    expect(subscribeOutboxStream(0, vi.fn())).toBeNull();

    const listeners: Record<string, (ev: Event) => void> = {};
    let createdUrl = '';
    class MockEventSource {
      onerror: (() => void) | null = null;
      constructor(url: string) {
        createdUrl = url;
      }
      addEventListener(name: string, fn: (ev: Event) => void) {
        listeners[name] = fn;
      }
    }
    vi.stubGlobal('EventSource', MockEventSource);

    const onEvent = vi.fn();
    const onError = vi.fn();
    const src = subscribeOutboxStream(42, onEvent, onError);
    expect(src).not.toBeNull();
    expect(createdUrl).toBe('/console/api/events/stream?since_seq=42');

    // Valid cloudevent frame
    listeners.cloudevent({ data: JSON.stringify({ seq: 43, event: { type: 'node.up' } }) } as MessageEvent);
    expect(onEvent).toHaveBeenCalledWith({ seq: 43, event: { type: 'node.up' } });

    // Malformed JSON frame is silently ignored
    listeners.cloudevent({ data: '{not-json' } as MessageEvent);
    expect(onEvent).toHaveBeenCalledTimes(1);

    // Error callback invoked
    (src as unknown as MockEventSource).onerror?.();
    expect(onError).toHaveBeenCalledTimes(1);
  });

  it('upload helpers reject immediately on pre-aborted signal and map bucket/share kind in uploadCommand', async () => {
    const aborted = new AbortController();
    aborted.abort();

    const file = new File(['abc'], 'a.txt', { type: 'text/plain' });
    await expect(
      uploadFile('ml-data', 'a.txt', file, 'csrf-u', { kind: 'objects', signal: aborted.signal }),
    ).rejects.toMatchObject({ name: 'AbortError' });

    await expect(
      sendUploadPart(
        { csrf: 'csrf-u', kind: 'objects', share: 'ml-data', path: 'a.txt' },
        'up-1',
        1,
        new Blob(['abc']),
        'sha256base64',
        { signal: aborted.signal },
      ),
    ).rejects.toMatchObject({ name: 'AbortError' });

    fetchMock.mockResolvedValueOnce(makeJsonResponse({ session: { id: 'up-1' }, parts: [], next_part: null }));
    await uploadCommand(
      { csrf: 'csrf-u', kind: 'objects', share: 'ml-data', path: 'a.txt' },
      'begin',
      { size: 3 },
    );
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/console/api/user/uploads/command',
      expect.objectContaining({
        body: JSON.stringify({
          operation: 'begin',
          kind: 'bucket',
          share: 'ml-data',
          path: 'a.txt',
          size: 3,
        }),
      }),
    );

    fetchMock.mockResolvedValueOnce(makeJsonResponse({ session: { id: 'up-2' }, parts: [], next_part: null }));
    await uploadCommand(
      { csrf: 'csrf-u', kind: 'files', share: 'team-files', path: 'doc.txt' },
      'complete',
      { id: 'up-2' },
    );
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/console/api/user/uploads/command',
      expect.objectContaining({
        body: JSON.stringify({
          operation: 'complete',
          kind: 'share',
          share: 'team-files',
          path: 'doc.txt',
          id: 'up-2',
        }),
      }),
    );
  });
});
