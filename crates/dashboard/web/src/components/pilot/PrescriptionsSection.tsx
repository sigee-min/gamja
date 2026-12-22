import type * as React from 'react';
import { ChevronDown, ChevronUp } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { DOCK_CLASS } from '@/components/shared/notifications';
import { t } from '@/lib/i18n';
import type {
  AutopilotApprovalCard,
  DecisionPrescription,
  Locale,
} from '@/lib/types';
import { cn } from '@/lib/utils';
import { resolveDecisionPresentation } from './pilotDerivedState';
import { formatTierLabel, type PilotInspectorTarget } from './pilotTypes';

interface PrescriptionsSectionProps {
  open: boolean;
  totalCount: number;
  visiblePrescriptions: DecisionPrescription[];
  extraCards: AutopilotApprovalCard[];
  cardsById: Map<string, AutopilotApprovalCard>;
  prescriptionsByCardId: Map<string, DecisionPrescription>;
  confirmVerb: string;
  disabled: boolean;
  locale: Locale;
  onToggleOpen: () => void;
  onSendPrompt: (text: string) => void;
  onInspect: (target: PilotInspectorTarget) => void;
}

export function PrescriptionsSection({
  open,
  totalCount,
  visiblePrescriptions,
  extraCards,
  cardsById,
  prescriptionsByCardId,
  confirmVerb,
  disabled,
  locale,
  onToggleOpen,
  onSendPrompt,
  onInspect,
}: PrescriptionsSectionProps) {
  return (
    <div className={cn(DOCK_CLASS.panelPrescriptionsSection, 'border-b border-line bg-bg')}>
      <button
        type="button"
        onClick={onToggleOpen}
        aria-expanded={open}
        className={cn(
          DOCK_CLASS.panelPrescriptionsToggle,
          'flex w-full shrink-0 items-center justify-between px-3 py-2 text-left text-xs font-semibold text-ink transition hover:bg-sunk',
        )}
      >
        <span className="flex items-center gap-2">
          <span>{t('autopilot.prescriptions', undefined, locale)}</span>
          <span className="font-normal text-ink3 tabular-nums">{totalCount}</span>
        </span>
        {open ? (
          <ChevronUp className="h-3.5 w-3.5 text-ink3" />
        ) : (
          <ChevronDown className="h-3.5 w-3.5 text-ink3" />
        )}
      </button>

      {open && (
        <div
          className={cn(
            DOCK_CLASS.panelPrescriptions,
            'divide-y divide-line px-3 pb-2',
          )}
        >
          {visiblePrescriptions.length === 0 && extraCards.length === 0 ? (
            <p className="py-1 text-xs text-ink3">
              {t('autopilot.no_prescriptions', undefined, locale)}
            </p>
          ) : (
            <>
              {visiblePrescriptions.map((rx) => {
                const matchedCard = rx.approval_card_id
                  ? (cardsById.get(rx.approval_card_id) ?? null)
                  : null;
                const presentation = resolveDecisionPresentation(matchedCard, rx);
                return (
                  <article key={rx.prescription_id} className="py-2 first:pt-0.5">
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="min-w-0 truncate text-sm font-medium text-ink">{rx.title}</span>
                      <span className="shrink-0 text-xs text-ink3 tabular-nums">
                        {rx.confidence_pct}%
                      </span>
                    </div>
                    <MetaLine
                      parts={[
                        formatTierLabel(rx.tier),
                        <StatusLabel key="status" state={presentation.status} textOnly />,
                        presentation.review &&
                          `${t('decision_ai.brand', undefined, locale)} ${presentation.review.decision} ${presentation.review.confidence_pct}%`,
                      ]}
                    />
                    {presentation.review?.fallback_reason && (
                      <p className="mt-0.5 text-xs text-warn">
                        {presentation.review.fallback_reason}
                      </p>
                    )}
                    <div className="mt-1 flex flex-wrap items-center gap-3">
                      <TextAction
                        disabled={disabled}
                        aria-label={t('pilot.explain_aria', { id: rx.prescription_id }, locale)}
                        onClick={() => onSendPrompt(`Explain ${rx.prescription_id}`)}
                      >
                        {t('autopilot.explain', undefined, locale)}
                      </TextAction>
                      {presentation.canConfirm && presentation.cardId && (
                        <TextAction
                          strong
                          disabled={disabled}
                          aria-label={`${confirmVerb} ${presentation.cardId}`}
                          onClick={() => onSendPrompt(`${confirmVerb} ${presentation.cardId}`)}
                        >
                          {t('autopilot.confirm', undefined, locale)}
                        </TextAction>
                      )}
                      {presentation.canInspect && (
                        <TextAction
                          onClick={() =>
                            onInspect({
                              cardId: presentation.cardId,
                              prescriptionId: rx.prescription_id,
                            })
                          }
                        >
                          {t('decision_ai.inspect_dossier', undefined, locale)}
                        </TextAction>
                      )}
                    </div>
                  </article>
                );
              })}
              {extraCards.map((card) => {
                const matchedRx = prescriptionsByCardId.get(card.card_id) ?? null;
                const presentation = resolveDecisionPresentation(card, matchedRx);
                return (
                  <article key={card.card_id} className="py-2 first:pt-0.5">
                    <span className="block truncate text-sm font-medium text-ink">
                      {card.action_name}
                    </span>
                    <MetaLine
                      parts={[
                        <StatusLabel key="status" state={presentation.status} textOnly />,
                        presentation.review &&
                          `${t('decision_ai.brand', undefined, locale)} ${presentation.review.decision} ${presentation.review.confidence_pct}%`,
                      ]}
                    />
                    {presentation.review?.fallback_reason && (
                      <p className="mt-0.5 text-xs text-warn">
                        {presentation.review.fallback_reason}
                      </p>
                    )}
                    <div className="mt-1">
                      <TextAction
                        onClick={() =>
                          onInspect({
                            cardId: card.card_id,
                            prescriptionId: matchedRx?.prescription_id ?? null,
                          })
                        }
                      >
                        {t('decision_ai.inspect_dossier', undefined, locale)}
                      </TextAction>
                    </div>
                  </article>
                );
              })}
            </>
          )}
        </div>
      )}
    </div>
  );
}

/** One muted line of facts joined by middle dots; falsy parts are skipped. */
function MetaLine({ parts }: { parts: React.ReactNode[] }) {
  const shown = parts.filter(Boolean);
  return (
    <p className="mt-0.5 flex flex-wrap items-baseline gap-x-2 text-xs text-ink3">
      {shown.map((part, i) => (
        <span key={i} className="inline-flex items-baseline gap-2">
          {i > 0 && <span aria-hidden>·</span>}
          {part}
        </span>
      ))}
    </p>
  );
}

function TextAction({
  strong,
  className,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { strong?: boolean }) {
  return (
    <button
      type="button"
      {...props}
      className={cn(
        'text-xs font-medium underline-offset-2 transition hover:underline disabled:opacity-50',
        strong ? 'text-ink' : 'text-ink3 hover:text-ink',
        className,
      )}
    />
  );
}
