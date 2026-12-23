import * as React from 'react';
import { Send } from 'lucide-react';
import { DOCK_CLASS } from '@/components/shared/notifications';
import { IconButton } from '@/components/ui/icon-button';
import { Input } from '@/components/ui/input';
import { Surface } from '@/components/ui/motion';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { cn } from '@/lib/utils';
import { promptLabel } from './pilotDerivedState';

export interface PilotDraftStore {
  getSnapshot: () => string;
  setValue: (next: string) => void;
  subscribe: (listener: () => void) => () => void;
}

export function createPilotDraftStore(initial = ''): PilotDraftStore {
  let value = initial;
  const listeners = new Set<() => void>();
  return {
    getSnapshot: () => value,
    setValue: (next: string) => {
      if (next === value) return;
      value = next;
      listeners.forEach((listener) => listener());
    },
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}

interface InputBarProps {
  draftStore: PilotDraftStore;
  suggestedChips: string[];
  disabled: boolean;
  locale: Locale;
  onSendPrompt: (text: string) => void;
}

export const InputBar = React.memo(function InputBar({
  draftStore,
  suggestedChips,
  disabled,
  locale,
  onSendPrompt,
}: InputBarProps) {
  const input = React.useSyncExternalStore(
    draftStore.subscribe,
    draftStore.getSnapshot,
    draftStore.getSnapshot,
  );

  // The first suggestions come with the panel; only later ones appear on their own.
  const [still, setStill] = React.useState(true);
  React.useEffect(() => setStill(false), []);

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || disabled) return;
    draftStore.setValue('');
    onSendPrompt(trimmed);
  }

  function handleChipClick(chip: string) {
    if (disabled) return;
    draftStore.setValue('');
    onSendPrompt(chip);
  }

  return (
    <div
      className={cn(
        DOCK_CLASS.panelInput,
        'flex min-w-0 shrink-0 flex-col gap-2 border-t border-line px-4 py-3',
      )}
    >
      {suggestedChips.length > 0 && (
        <div className={cn(DOCK_CLASS.panelChips, 'flex flex-col items-start')}>
          {suggestedChips.slice(0, 3).map((chip) => (
            <Surface key={chip} move="suggestion" still={still} className="flex">
              <button
                type="button"
                disabled={disabled}
                onClick={() => handleChipClick(chip)}
                className="min-h-7 text-left text-accent hover:underline disabled:text-ink3 phone:min-h-11"
              >
                {promptLabel(chip, locale)}
              </button>
            </Surface>
          ))}
        </div>
      )}

      <form onSubmit={handleSubmit} className="flex shrink-0 items-center gap-2">
        <Input
          value={input}
          onChange={(e) => draftStore.setValue(e.target.value)}
          placeholder={t('autopilot.ask_placeholder', undefined, locale)}
          aria-label={t('autopilot.ask_submit', undefined, locale)}
          disabled={disabled}
          className="min-w-0 flex-1 text-sm"
        />
        <IconButton
          icon={Send}
          label={t('autopilot.ask_submit', undefined, locale)}
          type="submit"
          variant="secondary"
          size="md"
          disabled={disabled || !input.trim()}
        />
      </form>
    </div>
  );
});
