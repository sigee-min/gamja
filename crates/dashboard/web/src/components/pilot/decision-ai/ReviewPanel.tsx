import { StatusLabel } from '@/components/shared/StatusLabel';
import { t } from '@/lib/i18n';
import type { AutopilotApprovalCard, Locale, Tier2AiReview } from '@/lib/types';
import { Fact } from './Fact';

const VERDICT_STATES: Record<string, string> = { approve: 'approved', reject: 'rejected' };

/** What the review decided, in words. An unknown verdict shows as the server sent it. */
export function verdictText(verdict: string, locale: Locale): string {
  return t(`opsView.pilot.verdict.${verdict}`, verdict, locale);
}

export interface ReviewPanelProps {
  review: Tier2AiReview | null;
  card: AutopilotApprovalCard | null;
  locale: Locale;
}

export function ReviewPanel({ review, card, locale }: ReviewPanelProps) {
  const decidedBy = card?.decided_by?.trim() || null;
  const decisionReason = card?.decision_reason?.trim() || null;

  return (
    <div className="space-y-4">
      {!review ? (
        <p className="text-ink2">{t('decision_ai.no_review', undefined, locale)}</p>
      ) : (
        <dl className="space-y-2">
          <Fact label={t('decision_ai.verdict', undefined, locale)}>
            <div className="flex flex-wrap items-baseline gap-x-3">
              <StatusLabel
                state={VERDICT_STATES[review.decision] ?? 'warning'}
                label={verdictText(review.decision, locale)}
              />
              <span className="text-ink3 tabular-nums">
                {`${t('decision_ai.confidence', undefined, locale)} ${review.confidence_pct}%`}
              </span>
            </div>
          </Fact>
          {review.fallback_reason && (
            <Fact label={t('decision_ai.fallback_reason', undefined, locale)}>
              {review.fallback_reason}
            </Fact>
          )}
          <Fact label={t('decision_ai.reasoning', undefined, locale)} className="whitespace-pre-wrap">
            {review.reasoning}
          </Fact>
          {review.risk_checks.length > 0 && (
            <Fact label={t('decision_ai.risk_checks', undefined, locale)}>
              <ul className="list-inside list-disc">
                {review.risk_checks.map((check, idx) => (
                  <li key={idx}>{check}</li>
                ))}
              </ul>
            </Fact>
          )}
          <Fact label={t('decision_ai.actor', undefined, locale)} className="font-code text-xs">
            {review.actor}
          </Fact>
          <Fact label={t('decision_ai.model', undefined, locale)} className="font-code text-xs">
            {review.model}
          </Fact>
          {review.evidence_hash && (
            <Fact label={t('decision_ai.evidence_hash', undefined, locale)} className="font-code text-xs text-ink2">
              {review.evidence_hash}
            </Fact>
          )}
        </dl>
      )}

      {(decidedBy || decisionReason) && (
        <section
          aria-label={t('decision_ai.recorded_decision', undefined, locale)}
          className="space-y-2 border-t border-line pt-4"
        >
          <h3 className="font-semibold">{t('decision_ai.recorded_decision', undefined, locale)}</h3>
          <dl className="space-y-2">
            {decidedBy && (
              <Fact label={t('decision_ai.decided_by', undefined, locale)} className="font-code">
                {decidedBy}
              </Fact>
            )}
            {decisionReason && (
              <Fact
                label={t('decision_ai.decision_reason', undefined, locale)}
                className="whitespace-pre-wrap"
              >
                {decisionReason}
              </Fact>
            )}
          </dl>
        </section>
      )}
    </div>
  );
}
