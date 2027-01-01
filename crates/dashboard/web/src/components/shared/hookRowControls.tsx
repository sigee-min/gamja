import { Play, Trash2 } from 'lucide-react';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { RowActions } from '@/components/shared/RowActions';
import type { useHookActions } from '@/components/shared/useHookActions';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';
import type { HookConfig, Locale } from '@/lib/types';

export type HookRowActions = Omit<ReturnType<typeof useHookActions>, 'saveHook'>;

/** The texts of each console; the key also selects its delete confirmation. */
const TEXTS = {
  hook: { toggle: 'deliverySecurity.switch_label', test: 'deliverySecurity.send_test', testName: 'deliverySecurity.test_label' },
  webhook: { toggle: 'webhooks.toggle_aria', test: 'op.test', testName: 'op.test' },
};

/** The controls of one webhook row. All of them wait while an action on that webhook is pending. */
export function hookRowControls(
  action: keyof typeof TEXTS,
  hook: HookConfig,
  { pendingIds, toggleHook, testHook, deleteHook }: HookRowActions,
  locale?: Locale,
) {
  const disabled = pendingIds.has(hook.id);
  const params = { name: hook.name, id: hook.id };
  const text = (key: string) => t(key, params, locale);
  const { toggle, test, testName } = TEXTS[action];
  return {
    toggle: (
      <Switch
        checked={hook.enabled}
        disabled={disabled}
        onCheckedChange={(checked) => void toggleHook(hook, checked)}
        aria-label={text(toggle)}
      />
    ),
    actions: (
      <ActionConfirmation action={action} params={params} disabled={disabled} onConfirm={() => void deleteHook(hook)}>
        {(ask) => (
          <RowActions
            rowLabel={hook.name}
            inline={[{ label: text(test), ariaLabel: text(testName), icon: Play, disabled, onClick: () => void testHook(hook) }]}
            menu={[{ label: text('user.delete'), ariaLabel: text('hooks.delete_label'), icon: Trash2, danger: true, disabled, onClick: ask }]}
          />
        )}
      </ActionConfirmation>
    ),
  };
}
