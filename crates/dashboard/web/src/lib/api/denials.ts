import { ApiError, fetchJson } from './client';

interface Condition {
  operator: string;
  key: string;
  expected: string[];
  actual?: 'redacted' | { value: string } | { same_account: string };
  result: string;
}

export interface Source {
  source: string;
  policy_arn: string;
  hidden?: boolean;
  statements?: {
    sid?: string;
    outcome: string;
    effect: 'Allow' | 'Deny';
    action_match: boolean;
    resource_match: boolean;
    principal_match?: boolean;
    conditions?: Condition[];
  }[];
}

type Decision = 'allow' | { deny: string | { kind: string } };
export interface Trace {
  decision: Decision;
  deciding_stage: string;
  sources: Source[];
  truncated: boolean;
}

export interface Denial {
  request_id: string;
  principal_arn: string;
  action: string;
  resource: string;
  at_ms: number;
  deny_reason: string;
  trace: Trace;
  truncated: boolean;
}

export interface Replay {
  decision: Decision;
  trace: Trace;
  unreproduced: string[];
}

const path = '/auth/v1/denials';

export function listDenials(query: URLSearchParams, signal: AbortSignal) {
  return fetchJson<{ items: Denial[]; next_page?: string }>(`${path}?${query}`, { signal });
}

function detailPath(id: string) {
  if (!id || id === '.' || id === '..' || id.includes('/')) throw new Error('Invalid request ID');
  return `${path}/${encodeURIComponent(id)}`;
}

export async function getDenial(id: string, signal: AbortSignal) {
  // The denial writer may still be processing the request when the toast opens.
  const delays = [250, 500, 1000];
  for (const delay of delays) {
    try {
      return await read();
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 404)) throw error;
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }
  return read();

  async function read() {
    signal.throwIfAborted();
    const detail = await fetchJson<Denial & { is_owner?: boolean }>(detailPath(id), { signal });
    if (detail.request_id !== id) throw new Error('Unexpected denial request ID');
    return detail;
  }
}

export function replayDenial(id: string, csrf: string) {
  return fetchJson<Replay>(`${detailPath(id)}/replay`, {
    method: 'POST',
    headers: { 'X-CSRF-Token': csrf },
  });
}
