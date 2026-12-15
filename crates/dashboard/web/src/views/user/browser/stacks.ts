import { fetchJson, jsonPost } from '@/lib/api/client';

export type Member = { service: 's3' | 'rdb' | 'table' | 'vector' | 'kv'; resource: string };
export type Stack = {
  stack_id: string;
  name: string;
  state: 'Creating' | 'Merging' | 'Ready' | 'RollingBack' | 'Failed' | 'Compensating' | 'Deleting';
  step: number;
  as_of_ms: number;
  owner_principal: string;
  members: (Member & { branch_id: string })[];
  error?: string;
};
export type Point = { name: string; as_of_ms: number; stack_id: string };
export type Strategy = 'fail_on_conflict' | 'prefer_branch' | 'prefer_main';
export type Key =
  | { service: 'table'; table: string; pk: Record<string, unknown> }
  | { service: 's3'; bucket: string; key: string; version_id?: string }
  | {
      service: 'rdb' | 'rdb_schema';
      database: string;
      schema: string;
      table: string;
      pk?: unknown[];
    };
export type Image =
  | 'Absent'
  | 'Oversized'
  | 'Unavailable'
  | { Table: Record<string, unknown> }
  | { Rdb: [string, unknown][] }
  | { S3Bytes: number };
type Entry = {
  key: Key;
  change: 'added' | 'modified' | 'deleted';
  branch_etag?: string;
  base_etag?: string;
  main_etag?: string;
};
type Diff = {
  member: Stack['members'][number];
  page: { entries: Entry[]; next_cursor?: string };
  details?: Record<'base' | 'branch' | 'main', Image>[];
};
type Preview = {
  stack_id: string;
  strategy: Strategy;
  eligible: boolean;
  conflict_count: number;
  conflicts: (Member & { keys: Key[]; count: number; truncated: boolean })[];
};
type Page<T> = { items: T[]; next_cursor?: string };
type Merge = { strategy: Strategy; merge_id: string };
const root = '/console/api/user/stack-branches';
export function membersOf(stack: Stack) {
  return stack.members.map(({ service, resource }) => ({ service, resource }));
}
function scope(stack: Stack) {
  return { name: stack.name, members: membersOf(stack) };
}

export function stacks(csrf: string) {
  return {
    list: (cursor: string | null, signal: AbortSignal) =>
      fetchJson<Page<Stack>>(root + (cursor ? '?cursor=' + encodeURIComponent(cursor) : ''), {
        signal,
      }),
    get: (name: string, signal: AbortSignal) =>
      fetchJson<Stack>(root + '/get?name=' + encodeURIComponent(name), { signal }),
    create: (name: string, members: Member[], time: string, point?: Point) =>
      point
        ? jsonPost<Stack>(
            root + '/fork',
            {
              CreateBranchFromPoint: {
                members,
                request: { destination: name, point: point.name, stack_id: point.stack_id },
              },
            },
            csrf,
          )
        : jsonPost<Stack>(
            root,
            {
              name,
              members,
              as_of: time ? { kind: 'timestamp_ms', value: Date.parse(time) } : { kind: 'latest' },
            },
            csrf,
          ),
    points: (members: Member[], cursor: string | null, signal: AbortSignal) =>
      jsonPost<Page<Point>>(
        root + '/points',
        { ListRestorePoints: { members, request: { page: { cursor } } } },
        csrf,
        { signal },
      ),
    diff: async (stack: Stack, member: number, cursor: string | null, signal: AbortSignal) => {
      const result = await jsonPost<Diff>(
        root + '/diff',
        { DiffBranch: [scope(stack), { detail: true, member, cursor, limit: 8 }] },
        csrf,
        { signal },
      );
      if (result.member.branch_id !== stack.members[member].branch_id)
        throw new Error('Stack changed. Refresh the stack.');
      return { ...result, next_cursor: result.page.next_cursor };
    },
    preview: (stack: Stack, merge: Merge | undefined, signal: AbortSignal) =>
      jsonPost<Preview>(
        root + '/preview',
        { PreviewBranch: [scope(stack), merge ? { Merge: merge } : 'Promote'] },
        csrf,
        { signal },
      ),
    apply: (stack: Stack, merge?: Merge) =>
      merge
        ? jsonPost<Stack>(root + '/merge', { MergeBranch: [scope(stack), merge] }, csrf)
        : jsonPost<null>(root + '/promote', { PromoteBranch: scope(stack) }, csrf),
    rollback: (stack: Stack, point: Point) =>
      jsonPost<{ safety_stack: string }>(
        root + '/rollback',
        { RollbackBranch: { members: membersOf(stack), request: { RestorePoint: point.name } } },
        csrf,
      ),
  };
}
