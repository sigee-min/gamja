import { RefreshCw, X } from 'lucide-react';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { DOCK_CLASS } from '@/components/shared/notifications';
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
        'flex shrink-0 items-center justify-between gap-2 border-b border-line bg-nav px-3 py-3 text-ink',
      )}
    >
      <div className="flex min-w-0 items-center gap-2">
        <img
          src="/console/assets/brand/mark-inverse.svg"
          alt=""
          className="h-4 w-4 shrink-0"
        />
        <span className="shrink-0 text-sm font-semibold">Pilot</span>
        {modeLabel && <span className="shrink-0 text-xs text-ink2">{modeLabel}</span>}
        {attachedTarget && (
          <span className="inline-flex min-w-0 items-center gap-1 text-xs text-ink2">
            <span aria-hidden className="text-ink2">·</span>
            <span className="truncate font-code">{attachedTarget.id}</span>
            <button
              type="button"
              onClick={onClearAttachedTarget}
              aria-label={t('pilot.detach_target', undefined, locale)}
              className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full text-ink2 hover:text-ink"
            >
              <X className="h-2.5 w-2.5" />
            </button>
          </span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1">
        <button
          type="button"
          disabled={busy || analyzing}
          onClick={onRunAnalyze}
          title={t('autopilot.run_native_decision', undefined, locale)}
          className="inline-flex h-7 items-center gap-1 rounded-md border border-line bg-line px-2 text-xs font-medium text-ink transition hover:bg-line disabled:opacity-50"
        >
          <RefreshCw className={cn('h-3 w-3', analyzing && 'animate-spin')} />
          <span>
            {analyzing
              ? t('autopilot.analyzing', undefined, locale)
              : t('autopilot.analyze', undefined, locale)}
          </span>
        </button>
        <button
          type="button"
          onClick={onClose}
          aria-label={t('pilot.close', undefined, locale)}
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-ink2 transition hover:bg-line hover:text-ink"
        >
          <X className="h-4 w-4" />
        </button>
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
        'shrink-0 border-b border-line bg-sunk px-3 py-2',
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-ink3">
            {t('decision_ai.brand', undefined, locale)}
          </span>
          <div className="w-[118px]">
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
                    className="h-6 px-2 text-xs"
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
