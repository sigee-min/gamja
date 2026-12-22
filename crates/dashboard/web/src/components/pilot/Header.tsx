import { X } from 'lucide-react';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { DOCK_CLASS } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { t } from '@/lib/i18n';
import type {
  AutopilotContext,
  CircuitBreakerStatus,
  Locale,
  Tier2ApprovalMode,
} from '@/lib/types';
import { cn } from '@/lib/utils';

interface HeaderProps {
  modeLabel: string;
  attachedTarget: AutopilotContext | null;
  busy: boolean;
  analyzing: boolean;
  locale: Locale;
  onClearAttachedTarget: () => void;
  onRunAnalyze: () => void;
  onClose: () => void;
}

export function Header({
  modeLabel,
  attachedTarget,
  busy,
  analyzing,
  locale,
  onClearAttachedTarget,
  onRunAnalyze,
  onClose,
}: HeaderProps) {
  return (
    <header
      className={cn(
        DOCK_CLASS.panelHeader,
        'flex shrink-0 items-center justify-between gap-2 border-b border-line px-3 py-2',
      )}
    >
      <div className="flex min-w-0 items-center gap-2">
        <span className="shrink-0 text-base font-semibold">Pilot</span>
        {modeLabel && <span className="shrink-0 text-xs text-ink3">{modeLabel}</span>}
        {attachedTarget && (
          <span className="inline-flex min-w-0 items-center gap-1 text-xs text-ink3">
            <span aria-hidden className="text-ink3">·</span>
            <span className="truncate font-code">{attachedTarget.id}</span>
            <button
              type="button"
              onClick={onClearAttachedTarget}
              aria-label={t('pilot.detach_target', undefined, locale)}
              className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md hover:text-ink"
            >
              <X className="h-3 w-3" />
            </button>
          </span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1">
        <Button
          size="sm"
          disabled={busy}
          loading={analyzing}
          onClick={onRunAnalyze}
          title={t('autopilot.run_native_decision', undefined, locale)}
        >
          {analyzing
            ? t('autopilot.analyzing', undefined, locale)
            : t('autopilot.analyze', undefined, locale)}
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          icon={X}
          onClick={onClose}
          aria-label={t('pilot.close', undefined, locale)}
        />
      </div>
    </header>
  );
}

interface PilotDecisionBarProps {
  tier2Mode: Tier2ApprovalMode;
  modeBusy: boolean;
  modeError: string;
  modeTimedOut?: boolean;
  breaker: CircuitBreakerStatus;
  locale: Locale;
  onTier2ModeChange: (nextMode: Tier2ApprovalMode) => void;
}

export function PilotDecisionBar({
  tier2Mode,
  modeBusy,
  modeError,
  modeTimedOut = false,
  breaker,
  locale,
  onTier2ModeChange,
}: PilotDecisionBarProps) {
  return (
    <div
      tabIndex={-1}
      className={cn(
        DOCK_CLASS.panelDecisionBar,
        'shrink-0 border-b border-line px-3 py-2',
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-ink3">
            {t('decision_ai.brand', undefined, locale)}
          </span>
          <div className="w-36">
            <ActionConfirmation
              action="auto_approve"
              params={{ limit: breaker.limit }}
              disabled={modeBusy}
              onConfirm={() => onTier2ModeChange('auto_approve')}
            >
              {(ask) => (
                <Select
                  value={tier2Mode}
                  disabled={modeBusy}
                  onValueChange={(value) =>
                    value === 'auto_approve' ? ask() : onTier2ModeChange(value as Tier2ApprovalMode)
                  }
                >
                  <SelectTrigger
                    size="sm"
                    aria-label={t('decision_ai.tier2_mode', undefined, locale)}
                    className="px-2 text-xs"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto_approve">
                      {t('decision_ai.mode_auto_approve', undefined, locale)}
                    </SelectItem>
                    <SelectItem value="advisory">
                      {t('decision_ai.mode_advisory', undefined, locale)}
                    </SelectItem>
                    <SelectItem value="manual_only">
                      {t('decision_ai.mode_manual_only', undefined, locale)}
                    </SelectItem>
                  </SelectContent>
                </Select>
              )}
            </ActionConfirmation>
          </div>
        </div>
        <span
          aria-label={t('decision_ai.breaker_label', undefined, locale)}
          className={cn(
            'inline-flex items-baseline gap-2 text-xs',
            breaker.tripped ? 'text-bad' : 'text-ink3',
          )}
        >
          <span>{t('decision_ai.breaker_label', undefined, locale)}</span>
          <span className="font-medium tabular-nums text-ink2">{`${breaker.count} / ${breaker.limit}`}</span>
        </span>
      </div>
      {modeError && (
        <div
          role="alert"
          className={cn(
            'mt-1 text-xs',
            modeTimedOut ? 'text-warn' : 'text-bad',
          )}
        >
          {modeError}
        </div>
      )}
    </div>
  );
}
