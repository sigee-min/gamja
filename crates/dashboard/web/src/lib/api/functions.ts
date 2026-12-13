import { ApiError, jsonPost } from './client';

export type FunctionRef = { FunctionName: string; FunctionArn: string };
export type InvocationKey = { function: string; started_ms: number; request_id: string };
export const outcomes = ['Succeeded', 'Failed', 'Retrying', 'DeadLettered'] as const;
export type HistoryFilter = {
  since_ms?: number;
  until_ms?: number;
  status?: (typeof outcomes)[number];
};
type Invocation = {
  function_name: string;
  request_id: string;
  started_ms: number;
  status: NonNullable<HistoryFilter['status']>;
  attempts: number;
  duration_ms: number;
  error_type?: string;
  source: string | { Esm: { mapping_id: string } };
  payload_digest: string;
};
export type TraceEvent = {
  id: string;
  type: string;
  time: string;
  data: {
    function_name: string;
    status: string;
    started_ms?: number;
    invocation_id?: string;
    schedule_id?: string;
    esm_uuid?: string;
    error_type?: string;
  };
};
type Mapping = {
  UUID: string;
  State: string;
  EventSourceArn: string;
  ScheduleExpression?: string;
  ScheduleExpressionTimezone?: string;
  LastProcessingResult: string;
};
type Notification = {
  id?: string;
  function_arn: string;
  events: string[];
  prefix?: string;
  suffix?: string;
};
type DeadLetter = {
  message_id: string;
  request_id: string;
  function_name: string;
  enqueued_at_ms: number;
  failure?: { attempts: number; last_error_type: string; last_error_message: string };
};

export const redriveAction = 'lambda:RedriveDeadLetters';

// S3 and IAM use the canonical partition. ListFunctions returns AWS wire ARNs.
export function targetArn(fn: FunctionRef, all = false) {
  const arn = fn.FunctionArn.replace('arn:aws:lambda:', 'arn:gamja:function:');
  return all ? arn.slice(0, arn.lastIndexOf(':') + 1) + '*' : arn;
}

export function traceStream(name: string) {
  const query = name ? '?' + new URLSearchParams({ function: name }) : '';
  return new EventSource('/console/api/user/events/stream' + query);
}

export function functionClient(csrf: string) {
  const post = <T>(route: string, body: unknown, signal?: AbortSignal) =>
    jsonPost<T>('/console/api/user/functions/' + route, body, csrf, { signal });
  return {
    list: (marker: string | undefined, signal: AbortSignal) =>
      post<{ Functions: FunctionRef[]; NextMarker?: string }>('list', { marker }, signal),
    history: (name: string, filter: HistoryFilter, page: string | undefined, signal: AbortSignal) =>
      post<{ invocations: Invocation[]; next_page?: string }>(
        'invocations/list',
        { function: name, ...filter, page },
        signal,
      ),
    async invocation(key: InvocationKey, signal: AbortSignal) {
      // The trace can lead the asynchronous history writer. Retry only a missing row.
      for (const delay of [0, 250, 500, 1000, 2000]) {
        if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
        signal.throwIfAborted();
        try {
          return await post<Invocation>('invocations/get', key, signal);
        } catch (error) {
          if (!(error instanceof ApiError && error.status === 404)) throw error;
        }
      }
      return null;
    },
    mappings: (function_name: string, marker: string | undefined, signal: AbortSignal) =>
      post<{ EventSourceMappings: Mapping[]; NextMarker?: string }>(
        'triggers/list',
        { function_name, marker },
        signal,
      ),
    create: (
      input: Pick<
        Mapping,
        'EventSourceArn' | 'ScheduleExpression' | 'ScheduleExpressionTimezone'
      > & { FunctionName: string },
    ) => post<Mapping>('triggers/create', input),
    change: (action: 'enable' | 'disable' | 'delete', uuid: string) =>
      post<Mapping>('triggers/' + action, { uuid }),
    notifications: (bucket: string, signal: AbortSignal) =>
      post<Notification[]>('triggers/s3', { bucket }, signal),
    letters: (name: string | undefined, page: string | undefined, signal: AbortSignal) =>
      post<{ dead_letters: DeadLetter[]; next_page?: string }>(
        'dead-letters/list',
        { function: name, page },
        signal,
      ),
    async mayRedrive(resource: string, signal: AbortSignal) {
      const check = { action: redriveAction, resource };
      const { results } = await jsonPost<{ results: (typeof check & { decision: unknown })[] }>(
        '/auth/v1/authz/capabilities',
        { checks: [check] },
        csrf,
        { signal },
      );
      return results.some(
        (r) => r.action === check.action && r.resource === resource && r.decision === 'allow',
      );
    },
    // Capped moves return exact progress and continuation tokens even across all
    // functions. An uncapped account move only returns an opaque SQS handle.
    redrive: (name: string | undefined, page?: string) =>
      post<{ redriven_count: number; next_page?: string }>('dead-letters/redrive', {
        function: name,
        page,
        max_messages: 100,
      }),
  };
}
export type FunctionClient = ReturnType<typeof functionClient>;
