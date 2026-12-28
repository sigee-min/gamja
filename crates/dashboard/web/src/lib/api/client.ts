export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly requestId?: string;
  readonly denialId?: string;

  constructor(status: number, message?: string, code?: string, requestId?: string, denialId?: string) {
    super(message || `Request failed (${status})`);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.denialId = denialId;
  }
}

export function apiErrorFromBody(status: number, body: unknown, headerId?: string) {
  const payload = body as Record<string, unknown> | null;
  const field = (value: unknown) =>
    typeof value === 'string' && value.trim() ? value : undefined;
  const code = field(payload?.code);
  const bodyId = field(payload?.request_id);
  return new ApiError(
    status,
    field(payload?.error) ?? field(payload?.message),
    code,
    bodyId ?? field(payload?.RequestId) ?? headerId,
    code === 'AccessDenied' ? bodyId : undefined,
  );
}

export async function buildApiError(response: Response): Promise<ApiError> {
  const headerId = response.headers?.get?.('x-amzn-requestid') ?? undefined;
  const ct = response.headers?.get?.('content-type') ?? '';
  let body: unknown;
  if (ct.includes('application/json') && typeof response.json === 'function') {
    try {
      body = await response.json();
    } catch {
      // Keep the status and correlation header for unreadable error responses.
    }
  }
  return apiErrorFromBody(response.status, body, headerId);
}

/** A local request deadline, not an HTTP status or intentional cancellation. */
export class RequestTimeoutError extends Error {
  constructor(timeoutMs: number) {
    super(`Request timed out after ${timeoutMs} ms`);
    this.name = 'RequestTimeoutError';
  }
}

export interface RequestOptions extends Omit<RequestInit, 'headers' | 'signal'> {
  timeoutMs?: number;
  responseType?: 'json' | 'text';
  /** The only status that counts as success, for a caller whose answer has no body to tell. */
  successStatus?: number;
  headers?: Record<string, string>;
  csrf?: string;
  branchName?: string | null;
  asOfMs?: number | null;
  signal?: AbortSignal;
}

export function withQuery(
  path: string,
  params?: Record<string, string | number | boolean | null | undefined>,
): string {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value != null) qs.set(key, String(value));
  }
  const query = qs.toString();
  return query ? `${path}?${query}` : path;
}

export function buildBranchHeaders(
  branchName?: string | null,
  asOfMs?: number | null,
): Record<string, string> {
  const headers: Record<string, string> = {};
  const trimmed = branchName?.trim();
  if (trimmed && trimmed !== 'main') {
    headers['x-gamja-branch'] = trimmed;
  }
  if (typeof asOfMs === 'number' && Number.isFinite(asOfMs) && asOfMs > 0) {
    headers['x-gamja-as-of'] = String(Math.floor(asOfMs));
  }
  return headers;
}

export async function request<T = unknown>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const {
    timeoutMs = 12_000,
    responseType = 'json',
    successStatus,
    csrf,
    branchName,
    asOfMs,
    headers: rawHeaders,
    signal: externalSignal,
    ...fetchOptions
  } = options;
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new RequestTimeoutError(timeoutMs)),
    timeoutMs,
  );
  const abort = () => controller.abort(externalSignal?.reason);
  externalSignal?.addEventListener('abort', abort, { once: true });
  if (externalSignal?.aborted) abort();

  const bHeaders = buildBranchHeaders(branchName, asOfMs);
  const mergedHeaders =
    csrf !== undefined || rawHeaders || Object.keys(bHeaders).length > 0
      ? {
          ...(csrf !== undefined ? { 'X-CSRF-Token': csrf } : {}),
          ...(rawHeaders || {}),
          ...bHeaders,
        }
      : undefined;

  try {
    const response = await fetch(path, {
      ...fetchOptions,
      ...(mergedHeaders ? { headers: mergedHeaders } : {}),
      credentials: 'same-origin',
      cache: 'no-store',
      signal: controller.signal,
    });
    if (!response.ok) throw await buildApiError(response);
    if (successStatus && response.status !== successStatus) {
      throw new Error(`Expected HTTP ${successStatus}, got ${response.status}`);
    }
    if (response.status === 204) return null as T;
    if (responseType === 'text') return (await response.text()) as T;
    return (await response.json()) as T;
  } catch (err) {
    // Fetch (especially response body reads) can reject with a generic AbortError.
    // The controller records the first abort reason, so deadlines stay failures
    // even if an external cancellation arrives before this catch runs.
    if (controller.signal.aborted) throw controller.signal.reason;
    throw err;
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener('abort', abort);
  }
}

export function fetchJson<T>(path: string, options: RequestOptions = {}): Promise<T> {
  return request<T>(path, { ...options, responseType: 'json' });
}

function jsonOptions(
  method: 'POST' | 'PUT',
  body: unknown,
  csrf?: string,
  options: RequestOptions = {},
): RequestOptions {
  return {
    ...options,
    method,
    ...(csrf !== undefined ? { csrf } : {}),
    headers: {
      'Content-Type': 'application/json',
      ...options.headers,
    },
    body: JSON.stringify(body),
  };
}

/** A required list envelope must not turn an invalid response into an empty list. */
export async function fetchRequiredArray<T>(
  path: string,
  field: string,
  options?: RequestOptions,
): Promise<T[]> {
  const response = await fetchJson<Record<string, T[]> | null>(path, options);
  const items = response?.[field];
  if (!Array.isArray(items)) throw new Error(`Invalid response: expected ${field} array`);
  return items;
}

export function postRequiredArray<T>(
  path: string,
  field: string,
  body: unknown,
  csrf: string,
  options?: RequestOptions,
): Promise<T[]> {
  return fetchRequiredArray<T>(path, field, jsonOptions('POST', body, csrf, options));
}

export function jsonPost<T>(
  path: string,
  body: unknown,
  csrf?: string,
  options?: RequestOptions,
): Promise<T> {
  return fetchJson<T>(path, jsonOptions('POST', body, csrf, options));
}

export function jsonPut<T>(
  path: string,
  body: unknown,
  csrf: string,
  options?: RequestOptions,
): Promise<T> {
  return fetchJson<T>(path, jsonOptions('PUT', body, csrf, options));
}

/** Outcome of a request whose failure must stay observable instead of collapsing to `null`. */
export type Settled<T> = { ok: true; value: T } | { ok: false; error: Error };

export function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err));
}

/**
 * Resolves to a `Settled` value so optional/secondary requests can run alongside a
 * primary request without hiding failures (use instead of `.catch(() => null)`).
 */
export async function settle<T>(promise: Promise<T>): Promise<Settled<T>> {
  try {
    return { ok: true, value: await promise };
  } catch (err) {
    return { ok: false, error: toError(err) };
  }
}

export type LoadErrorKind =
  | 'unauthorized'
  | 'forbidden'
  | 'not_found'
  | 'unavailable'
  | 'server'
  | 'network'
  | 'unknown';

/**
 * Classifies a load failure for operator-facing messaging. Status codes follow the
 * `model::ErrorKind` HTTP mapping (401/404/409/429/500/503).
 */
export function classifyLoadError(err: unknown): LoadErrorKind {
  if (err instanceof ApiError) {
    if (err.status === 401) return 'unauthorized';
    if (err.status === 403) return 'forbidden';
    if (err.status === 404 || err.status === 405) return 'not_found';
    if (err.status === 429 || err.status === 503) return 'unavailable';
    if (err.status >= 500) return 'server';
    return 'unknown';
  }
  if (
    err instanceof RequestTimeoutError ||
    (err instanceof Error && (err.name === 'AbortError' || err.name === 'TypeError'))
  ) {
    return 'network';
  }
  return 'unknown';
}
