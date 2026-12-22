import type * as React from 'react';
import { ChevronDown, ChevronUp } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { DOCK_CLASS } from '@/components/shared/notifications';
import { ageText } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import type {
  AutopilotApprovalCard,
  DecisionPrescription,
  Locale,
  Tier2AiReview,
  VerificationOutcome,
} from '@/lib/types';
import { cn } from '@/lib/utils';
import { Fact } from './decision-ai/Fact';
import { verdictText } from './decision-ai/ReviewPanel';
import { resolveDecisionPresentation } from './pilotDerivedState';
import { formatTierLabel, type PilotInspectorTarget } from './pilotTypes';

/** Suggestions that still wait for someone or something; the rest is history. */
const OPEN_STATES = new Set(['pending', 'pending_approval', 'in_flight', 'advisory']);

interface PrescriptionsSectionProps {
  open: boolean;
  /** A conversation is on screen and needs its room below. */
  talking: boolean;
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
  talking,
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
  const suggestions = [
    ...visiblePrescriptions.map((rx) => ({
      id: rx.prescription_id,
      rx,
      card: (rx.approval_card_id && cardsById.get(rx.approval_card_id)) || null,
    })),
    ...extraCards.map((card) => ({
      id: card.card_id,
      rx: null,
      card,
    })),
  ].map((entry) => {
    const linkedRx = entry.rx ?? prescriptionsByCardId.get(entry.id) ?? null;
    return { ...entry, linkedRx, presentation: resolveDecisionPresentation(entry.card, linkedRx) };
  });
  const isOpen = (entry: (typeof suggestions)[number]) => OPEN_STATES.has(entry.presentation.status);
  const waiting = suggestions.filter(isOpen);
  const earlier = suggestions.filter((entry) => !isOpen(entry));
  const firstToApprove = waiting.find((entry) => entry.rx && entry.presentation.canConfirm)?.id;

  const row = ({ id, rx, linkedRx, card, presentation }: (typeof suggestions)[number]) => {
    const live = OPEN_STATES.has(presentation.status);
    const { cardId } = presentation;
    const at = card?.decided_at_ms ?? rx?.created_at_ms ?? card?.created_at_ms;
    return (
      <article key={id} className="space-y-2 py-3 wrap-anywhere">
        <div>
          <h3 className="font-semibold">{rx?.title ?? card?.action_name}</h3>
          <p className="flex flex-wrap items-baseline gap-x-3 text-xs text-ink3">
            <StatusLabel state={presentation.status} className="text-xs" />
            {rx && <span>{formatTierLabel(rx.tier)}</span>}
            {rx && live && (
              <span>
                {t('decision_ai.confidence', undefined, locale)}{' '}
                <span className="text-ink tabular-nums">{rx.confidence_pct}%</span>
              </span>
            )}
            {at ? <span>{ageText(at)}</span> : null}
          </p>
        </div>
        <dl className="space-y-2">
          {live && rx && (
            <Fact label={t('opsView.pilot.why', undefined, locale)}>{rx.root_cause}</Fact>
          )}
          {live && !rx && card?.evidence_summary && (
            <Fact label={t('opsView.pilot.why', undefined, locale)}>{card.evidence_summary}</Fact>
          )}
          {live && (
            <Fact label={t('opsView.pilot.if_approved', undefined, locale)}>
              <EffectText rx={rx} card={card} locale={locale} />
            </Fact>
          )}
          <Outcome verification={rx?.verification} locale={locale} />
          <ReviewLine review={presentation.review} locale={locale} />
        </dl>
        <div className="flex flex-wrap items-center gap-2">
          {rx && presentation.canConfirm && cardId && (
            <Button
              size="sm"
              variant={id === firstToApprove ? 'primary' : 'secondary'}
              disabled={disabled}
              aria-label={`${t('opsView.pilot.approve', undefined, locale)} ${cardId}`}
              onClick={() => onSendPrompt(`${confirmVerb} ${cardId}`)}
            >
              {t('opsView.pilot.approve', undefined, locale)}
            </Button>
          )}
          {presentation.canInspect && (
            <Button
              size="sm"
              onClick={() =>
                onInspect({ cardId, prescriptionId: linkedRx?.prescription_id ?? null })
              }
            >
              {t('opsView.pilot.see_evidence', undefined, locale)}
            </Button>
          )}
          {rx && (
            <Button
              size="sm"
              variant="ghost"
              disabled={disabled}
              aria-label={t('pilot.explain_aria', { id: rx.prescription_id }, locale)}
              onClick={() => onSendPrompt(`Explain ${rx.prescription_id}`)}
            >
              {t('autopilot.explain', undefined, locale)}
            </Button>
          )}
        </div>
      </article>
    );
  };

  return (
    <div className={cn(DOCK_CLASS.panelPrescriptionsSection, 'border-b border-line')}>
      <button
        type="button"
        onClick={onToggleOpen}
        aria-expanded={open}
        className={cn(
          DOCK_CLASS.panelPrescriptionsToggle,
          'flex w-full shrink-0 items-center justify-between px-4 py-2 text-left font-semibold transition hover:bg-sunk phone:min-h-11',
        )}
      >
        <span className="flex items-center gap-2">
          <span>{t('opsView.pilot.suggestions', undefined, locale)}</span>
          <span className="font-normal text-ink3 tabular-nums">{waiting.length}</span>
        </span>
        {open ? (
          <ChevronUp aria-hidden className="h-4 w-4 text-ink3" />
        ) : (
          <ChevronDown aria-hidden className="h-4 w-4 text-ink3" />
        )}
      </button>

      {open && (
        // Tall windows give the reasons more room than the shared dock height, until an answer needs it.
        <div
          className={cn(
            DOCK_CLASS.panelPrescriptions,
            'px-4 pb-2',
            !talking && '[@media(min-height:48rem)]:max-h-[52vh]!',
          )}
        >
          {suggestions.length === 0 ? (
            <p className="py-1 text-ink3">{t('opsView.pilot.no_suggestions', undefined, locale)}</p>
          ) : (
            <div className="divide-y divide-line">{waiting.map(row)}</div>
          )}
          {earlier.length > 0 && (
            <section aria-label={t('opsView.pilot.earlier', undefined, locale)}>
              <h2 className="border-t border-line pt-3 text-xs text-ink3 first:border-t-0">
                {t('opsView.pilot.earlier', undefined, locale)}
              </h2>
              <div className="divide-y divide-line">{earlier.map(row)}</div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}

/** What runs, what it touches and how to take it back. */
function EffectText({
  rx,
  card,
  locale,
}: {
  rx: DecisionPrescription | null;
  card: AutopilotApprovalCard | null;
  locale: Locale;
}) {
  const reach = card?.dossier?.blast_radius ?? card?.blast_radius;
  const undo = rx?.rollback_hint ?? card?.rollback_hint;
  return (
    <>
      <div className="font-code">{rx?.recommended_action ?? card?.action_name}</div>
      {reach && <div>{t('opsView.pilot.affects', { what: reach }, locale)}</div>}
      {undo && <div>{t('opsView.pilot.undo', { how: undo }, locale)}</div>}
    </>
  );
}

function Outcome({
  verification,
  locale,
}: {
  verification: VerificationOutcome | null | undefined;
  locale: Locale;
}): React.ReactNode {
  if (!verification || verification.outcome === 'not_required') return null;
  return (
    <Fact label={t('opsView.pilot.result', undefined, locale)}>
      {verification.outcome === 'passed' ? verification.detail : verification.reason}
      {verification.outcome === 'rollback_failed' && (
        <div className="text-bad">{verification.rollback_error}</div>
      )}
    </Fact>
  );
}

function ReviewLine({ review, locale }: { review: Tier2AiReview | null; locale: Locale }) {
  if (!review) return null;
  return (
    <Fact label={t('opsView.pilot.review', undefined, locale)}>
      <span>
        {t(
          'opsView.pilot.review_line',
          { verdict: verdictText(review.decision, locale), pct: review.confidence_pct },
          locale,
        )}
      </span>
      {review.fallback_reason && <p className="text-warn">{review.fallback_reason}</p>}
    </Fact>
  );
}
