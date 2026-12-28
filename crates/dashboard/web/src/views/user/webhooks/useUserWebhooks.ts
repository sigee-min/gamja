import * as React from 'react';
import { useNotifications } from '@/components/shared/notifications';
import { useHookActions, type HookActionApi } from '@/components/shared/useHookActions';
import { useResource } from '@/hooks/useResource';
import {
  ApiError,
  deleteUserWebhook,
  getUserWebhookDlq,
  getUserWebhooks,
  replayUserWebhookDlq,
  testUserWebhook,
  upsertUserWebhook,
} from '@/lib/api';
import type { HookConfig } from '@/lib/types';
import { replayHookPages } from '@/lib/replayHookPages';
import { t } from '@/lib/i18n';

const USER_HOOK_API: HookActionApi = {
  upsert: (hook, csrf) => upsertUserWebhook(hook, csrf),
  test: (id, csrf) => testUserWebhook(id, csrf),
  remove: (id, csrf) => deleteUserWebhook(id, csrf),
};

async function loadOptionalWebhooks(): Promise<HookConfig[]> {
  try {
    const res = await getUserWebhooks();
    return res.hooks ?? [];
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return [];
    }
    throw err;
  }
}

async function loadOptionalWebhookDlq(cursor?: string): ReturnType<typeof getUserWebhookDlq> {
  try {
    return await getUserWebhookDlq(undefined, cursor);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return { entries: [] };
    }
    throw err;
  }
}

export function useUserWebhooks(csrfToken: string) {
  const { notify, done, failed } = useNotifications();
  const [busyDlqId, setBusyDlqId] = React.useState<string | null>(null);
  const [replayingAll, setReplayingAll] = React.useState(false);

  const hooksResource = useResource<HookConfig[]>(loadOptionalWebhooks, []);
  const [cursor, setCursor] = React.useState<string>();
  const dlqResource = useResource(() => loadOptionalWebhookDlq(cursor), [cursor], {
    key: cursor ?? '',
  });

  const loadAll = React.useCallback(async () => {
    await Promise.all([hooksResource.reload(), dlqResource.reload()]);
  }, [hooksResource.reload, dlqResource.reload]);

  const { busyHookId, saving, saveHook, toggleHook, testHook, deleteHook } = useHookActions({
    api: USER_HOOK_API,
    csrfToken,
    saveActionLabel: t('webhooks.save'),
    onUpdateHooks: (updater) => hooksResource.mutate((prev) => updater(prev ?? [])),
    onReload: loadAll,
  });

  const replayOne = React.useCallback(
    async (entryId: string) => {
      const operation = { action: t('webhooks.replay'), target: entryId };
      setBusyDlqId(entryId);
      try {
        await replayUserWebhookDlq(entryId, csrfToken);
        done(operation);
        await loadAll();
      } catch (err) {
        failed(operation, err);
      } finally {
        setBusyDlqId(null);
      }
    },
    [csrfToken, loadAll, done, failed],
  );

  const replayAll = React.useCallback(async () => {
    const entries = dlqResource.data?.entries ?? [];
    if (entries.length === 0 || replayingAll) return;
    setReplayingAll(true);
    try {
      const result = await replayHookPages(
        (cursor) => getUserWebhookDlq(undefined, cursor),
        (id) => replayUserWebhookDlq(id, csrfToken),
      );
      notify({
        tone: result.failed > 0 ? 'warning' : 'success',
        title: t('webhooks.replay_finished', { ok: result.succeeded, failed: result.failed }),
      });
    } catch (err) {
      failed({ action: t('webhooks.replay_all') }, err);
    } finally {
      await loadAll();
      setReplayingAll(false);
    }
  }, [csrfToken, dlqResource.data, loadAll, replayingAll, notify, failed]);

  return {
    hooksResource,
    dlqResource,
    cursor,
    setCursor,
    busyHookId,
    busyDlqId,
    replayingAll,
    saving,
    loadAll,
    saveHook,
    toggleHook,
    testHook,
    deleteHook,
    replayOne,
    replayAll,
  };
}
