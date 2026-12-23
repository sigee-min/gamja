import * as React from 'react';
import { hookFailureReason } from '@/components/shared/HookDlqTable';
import { useNotifications } from '@/components/shared/notifications';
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
import type { HookConfig, HookPreset } from '@/lib/types';
import { replayHookPages } from '@/lib/replayHookPages';
import { t } from '@/lib/i18n';

export interface CreateUserWebhookInput {
  id: string;
  name: string;
  preset: HookPreset;
  url: string;
  eventFilter: string;
  secret: string;
  dedupSecs: string;
  enabled: boolean;
}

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
  const [busyHookId, setBusyHookId] = React.useState<string | null>(null);
  const [busyDlqId, setBusyDlqId] = React.useState<string | null>(null);
  const [replayingAll, setReplayingAll] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const hooksResource = useResource<HookConfig[]>(loadOptionalWebhooks, []);
  const [cursor, setCursor] = React.useState<string>();
  const dlqResource = useResource(() => loadOptionalWebhookDlq(cursor), [cursor], {
    key: cursor ?? '',
  });

  const loadAll = React.useCallback(async () => {
    await Promise.all([hooksResource.reload(), dlqResource.reload()]);
  }, [hooksResource.reload, dlqResource.reload]);

  const saveHook = React.useCallback(
    async (input: CreateUserWebhookInput): Promise<boolean> => {
      if (!input.id.trim() || !input.name.trim() || !input.url.trim() || saving) return false;
      const operation = { action: t('webhooks.save'), target: input.name.trim() };
      setSaving(true);
      try {
        const eventTypes = input.eventFilter
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
        await upsertUserWebhook(
          {
            id: input.id.trim(),
            name: input.name.trim(),
            preset: input.preset,
            url: input.url.trim(),
            enabled: input.enabled,
            dedup_window_secs: Math.max(0, Number(input.dedupSecs) || 0),
            ...(input.secret.trim() ? { secret: input.secret.trim() } : {}),
            filter: {
              event_types: eventTypes,
              min_severity: 'info',
              subjects: [],
            },
          },
          csrfToken,
        );
        done(operation);
        await loadAll();
        return true;
      } catch (err) {
        failed(operation, err);
        return false;
      } finally {
        setSaving(false);
      }
    },
    [csrfToken, loadAll, saving, done, failed],
  );

  const toggleHook = React.useCallback(
    async (hook: HookConfig, nextEnabled: boolean) => {
      const operation = {
        action: t(`deliverySecurity.${nextEnabled ? 'turn_on' : 'turn_off'}`),
        target: hook.name,
      };
      setBusyHookId(hook.id);
      try {
        await upsertUserWebhook(
          {
            id: hook.id,
            name: hook.name,
            preset: hook.preset,
            url: hook.url,
            enabled: nextEnabled,
            dedup_window_secs: hook.dedup_window_secs,
            filter: hook.filter,
          },
          csrfToken,
        );
        hooksResource.mutate((prev) =>
          (prev ?? []).map((h) => (h.id === hook.id ? { ...h, enabled: nextEnabled } : h)),
        );
        done(operation);
      } catch (err) {
        failed(operation, err);
      } finally {
        setBusyHookId(null);
      }
    },
    [csrfToken, hooksResource.mutate, done, failed],
  );

  const testHook = React.useCallback(
    async (hook: HookConfig) => {
      const operation = { action: t('deliverySecurity.send_test'), target: hook.name, reads: true };
      setBusyHookId(hook.id);
      try {
        const res: { ok: boolean; record?: { error?: string | null } } = await testUserWebhook(
          hook.id,
          csrfToken,
        );
        if (res.ok) done(operation);
        else failed(operation, null, { detail: hookFailureReason(res.record?.error) });
        await loadAll();
      } catch (err) {
        failed(operation, err);
      } finally {
        setBusyHookId(null);
      }
    },
    [csrfToken, loadAll, done, failed],
  );

  const deleteHook = React.useCallback(
    async (hook: HookConfig) => {
      const operation = { action: t('confirm.hook_action'), target: hook.name };
      setBusyHookId(hook.id);
      try {
        await deleteUserWebhook(hook.id, csrfToken);
        done(operation);
        await loadAll();
      } catch (err) {
        failed(operation, err);
      } finally {
        setBusyHookId(null);
      }
    },
    [csrfToken, loadAll, done, failed],
  );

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
