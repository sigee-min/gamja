import * as React from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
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
  const { toast } = useToast();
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
        toast(t('webhooks.saved', { name: input.name.trim() }), 'success');
        await loadAll();
        return true;
      } catch (err) {
        toastFailure(
          toast,
          err instanceof ApiError
            ? t('webhooks.save_failed_status', { status: err.status })
            : t('webhooks.save_failed'),
          err,
        );
        return false;
      } finally {
        setSaving(false);
      }
    },
    [csrfToken, loadAll, saving, toast],
  );

  const toggleHook = React.useCallback(
    async (hook: HookConfig, nextEnabled: boolean) => {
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
        toast(
          t(nextEnabled ? 'webhooks.toggled_on' : 'webhooks.toggled_off', { name: hook.name }),
          'success',
        );
      } catch (err) {
        toastFailure(
          toast,
          err instanceof ApiError
            ? t('webhooks.update_failed_status', { status: err.status })
            : t('webhooks.update_failed'),
          err,
        );
      } finally {
        setBusyHookId(null);
      }
    },
    [csrfToken, hooksResource.mutate, toast],
  );

  const testHook = React.useCallback(
    async (hook: HookConfig) => {
      setBusyHookId(hook.id);
      try {
        const res = await testUserWebhook(hook.id, csrfToken);
        toast(
          res.ok
            ? t('webhooks.test_delivered', { name: hook.name })
            : t('webhooks.test_queued', { name: hook.name }),
          res.ok ? 'success' : 'warning',
        );
        await loadAll();
      } catch (err) {
        toastFailure(
          toast,
          err instanceof ApiError
            ? t('webhooks.test_failed_status', { status: err.status })
            : t('webhooks.test_failed'),
          err,
        );
      } finally {
        setBusyHookId(null);
      }
    },
    [csrfToken, loadAll, toast],
  );

  const deleteHook = React.useCallback(
    async (hook: HookConfig) => {
      setBusyHookId(hook.id);
      try {
        await deleteUserWebhook(hook.id, csrfToken);
        toast(t('webhooks.deleted', { name: hook.name }), 'success');
        await loadAll();
      } catch (err) {
        toastFailure(
          toast,
          err instanceof ApiError
            ? t('webhooks.delete_failed_status', { status: err.status })
            : t('webhooks.delete_failed'),
          err,
        );
      } finally {
        setBusyHookId(null);
      }
    },
    [csrfToken, loadAll, toast],
  );

  const replayOne = React.useCallback(
    async (entryId: string) => {
      setBusyDlqId(entryId);
      try {
        await replayUserWebhookDlq(entryId, csrfToken);
        toast(t('webhooks.replayed', { id: entryId }), 'success');
        await loadAll();
      } catch (err) {
        toastFailure(
          toast,
          err instanceof ApiError
            ? t('webhooks.replay_failed_status', { status: err.status })
            : t('webhooks.replay_failed'),
          err,
        );
      } finally {
        setBusyDlqId(null);
      }
    },
    [csrfToken, loadAll, toast],
  );

  const replayAll = React.useCallback(async () => {
    const entries = dlqResource.data?.entries ?? [];
    if (entries.length === 0 || replayingAll) return;
    setReplayingAll(true);
    try {
      const { succeeded, failed } = await replayHookPages(
        (cursor) => getUserWebhookDlq(undefined, cursor),
        (id) => replayUserWebhookDlq(id, csrfToken),
      );
      toast(
        t('webhooks.replay_finished', { ok: succeeded, failed }),
        failed > 0 ? 'warning' : 'success',
      );
    } catch (err) {
      toastFailure(toast, t('webhooks.replay_failed'), err);
    } finally {
      await loadAll();
      setReplayingAll(false);
    }
  }, [csrfToken, dlqResource.data, loadAll, replayingAll, toast]);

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
