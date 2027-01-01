import * as React from 'react';
import { hookFailureReason } from '@/components/shared/HookDlqTable';
import type { Operation } from '@/components/shared/notifications';
import { useNotifiedAction } from '@/hooks/useAsyncAction';
import { t } from '@/lib/i18n';
import type { HookConfig, HookPreset, HookSeverity, HookUpsertRequest } from '@/lib/types';

export interface HookFormInput {
  id: string;
  name: string;
  preset: HookPreset;
  severity: HookSeverity;
  url: string;
  eventFilter: string;
  secret: string;
  dedupSecs: string;
  enabled: boolean;
}

export interface HookActionApi {
  upsert: (hook: HookUpsertRequest, csrf: string) => Promise<unknown>;
  test: (id: string, csrf: string) => Promise<{ ok: boolean; record?: { error?: string | null } }>;
  remove: (id: string, csrf: string) => Promise<unknown>;
}

export interface UseHookActionsOptions {
  api: HookActionApi;
  csrfToken: string;
  saveActionLabel: string;
  onUpdateHooks: (updater: (prev: HookConfig[]) => HookConfig[]) => void;
  onReload: () => Promise<void> | void;
  awaitReloadOnSave?: boolean;
  onTestResult?: (hookId: string, failure: string | null) => void;
}

export function useHookActions(options: UseHookActionsOptions) {
  const { run: runSave, done, failed } = useNotifiedAction();
  // Admission and the disabled controls read this one set; `render` only shows that it changed.
  const [pendingIds] = React.useState(() => new Set<string>());
  const [, render] = React.useReducer((count: number) => count + 1, 0);
  const optionsRef = React.useRef(options);
  optionsRef.current = options;

  const runForHook = React.useCallback(
    async (hookId: string, operation: Operation, work: () => Promise<void>) => {
      if (pendingIds.has(hookId)) return;
      pendingIds.add(hookId);
      render();
      try {
        await work();
      } catch (err) {
        failed(operation, err);
      } finally {
        pendingIds.delete(hookId);
        render();
      }
    },
    [failed, pendingIds],
  );

  const saveHook = React.useCallback(
    async (input: HookFormInput): Promise<boolean> => {
      const id = input.id.trim();
      const name = input.name.trim();
      const url = input.url.trim();
      if (!id || !name || !url) return false;
      const { api, csrfToken, saveActionLabel, onReload, awaitReloadOnSave = true } = optionsRef.current;
      const operation = { action: saveActionLabel, target: name };
      const res = await runSave(operation, async () => {
        await api.upsert(
          {
            id,
            name,
            preset: input.preset,
            url,
            enabled: input.enabled,
            dedup_window_secs: Math.max(0, Number(input.dedupSecs) || 0),
            ...(input.secret.trim() ? { secret: input.secret.trim() } : {}),
            filter: {
              event_types: input.eventFilter.split(',').map((s) => s.trim()).filter(Boolean),
              min_severity: input.severity,
              subjects: [],
            },
          },
          csrfToken,
        );
        done(operation);
        if (awaitReloadOnSave) {
          await onReload();
        } else {
          try {
            void Promise.resolve(onReload()).catch(() => undefined);
          } catch {
            // Reload failures surface through the resource state, not as a save failure.
          }
        }
      });
      return res.ok;
    },
    [done, runSave],
  );

  const toggleHook = React.useCallback(
    (hook: HookConfig, nextEnabled: boolean) => {
      const operation = {
        action: t(`deliverySecurity.${nextEnabled ? 'turn_on' : 'turn_off'}`),
        target: hook.name,
      };
      return runForHook(hook.id, operation, async () => {
        const { id, name, preset, url, dedup_window_secs, filter } = hook;
        await optionsRef.current.api.upsert(
          { id, name, preset, url, enabled: nextEnabled, dedup_window_secs, filter },
          optionsRef.current.csrfToken,
        );
        optionsRef.current.onUpdateHooks((prev) =>
          prev.map((h) => (h.id === hook.id ? { ...h, enabled: nextEnabled } : h)),
        );
        done(operation);
      });
    },
    [done, runForHook],
  );

  const testHook = React.useCallback(
    (hook: HookConfig) => {
      const operation = { action: t('deliverySecurity.send_test'), target: hook.name, reads: true };
      return runForHook(hook.id, operation, async () => {
        const reply = await optionsRef.current.api.test(hook.id, optionsRef.current.csrfToken);
        const failure = reply.ok ? null : hookFailureReason(reply.record?.error);
        optionsRef.current.onTestResult?.(hook.id, failure);
        if (failure === null) done(operation);
        else failed(operation, null, { detail: failure });
        await optionsRef.current.onReload();
      });
    },
    [done, failed, runForHook],
  );

  const deleteHook = React.useCallback(
    (hook: HookConfig) => {
      const operation = { action: t('confirm.hook_action'), target: hook.name };
      return runForHook(hook.id, operation, async () => {
        await optionsRef.current.api.remove(hook.id, optionsRef.current.csrfToken);
        done(operation);
        await optionsRef.current.onReload();
      });
    },
    [done, runForHook],
  );

  return { pendingIds, saveHook, toggleHook, testHook, deleteHook };
}
