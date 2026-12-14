import type { HookDlqEntry } from './types';

// The opaque cursor is exclusive even when replay deletes the last row.
export async function replayHookPages(
  list: (cursor?: string) => Promise<{ entries: HookDlqEntry[]; next_cursor?: string | null }>,
  replay: (id: string) => Promise<unknown>,
) {
  let succeeded = 0;
  let failed = 0;
  let cursor: string | undefined;
  do {
    const page = await list(cursor);
    for (const entry of page.entries) {
      try {
        await replay(entry.entry_id);
        succeeded++;
      } catch {
        failed++;
      }
    }
    cursor = page.next_cursor ?? undefined;
  } while (cursor);
  return { succeeded, failed };
}
