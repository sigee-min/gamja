import { ShieldAlert, ShieldCheck, UserCheck } from 'lucide-react';
import { t } from '@/lib/i18n';
import type { AutopilotApprovalCard, Locale, Tier2AiReview } from '@/lib/types';
import { cn } from '@/lib/utils';
import { EvidenceHashBox } from './EvidenceHashBox';

function verdictTextClass(decision: string): string {
  if (decision === 'approve') return 'text-ok';
  if (decision === 'reject') return 'text-bad';
  return 'text-warn';
}

export interface ReviewPanelProps {
  review: Tier2AiReview | null;
  card: AutopilotApprovalCard | null;
  locale: Locale;
}

export function ReviewPanel({ review, card, locale }: ReviewPanelProps) {
  const decidedBy = card?.decided_by?.trim() || null;
  const decisionReason = card?.decision_reason?.trim() || null;
  const hasRecordedDecision = Boolean(decidedBy || decisionReason);

  return (
    <div className="space-y-3">
      {!review ? (
        <div className="rounded-lg border border-warn bg-warn-soft p-3 text-sm text-warn">
          <div className="flex items-center gap-2 font-semibold">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
            <span>{t('decision_ai.review_section', undefined, locale)}</span>
          </div>
          <p className="mt-1">{t('decision_ai.no_review', undefined, locale)}</p>
        </div>
      ) : (
        <>
          <div className="rounded-lg border border-line bg-card p-3 text-sm space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-ink">
                <ShieldCheck className="h-4 w-4 text-ink" />
                <span>{t('decision_ai.verdict', undefined, locale)}</span>
              </div>
              <div className="flex items-baseline gap-2 text-sm">
                <span className={cn('font-semibold capitalize', verdictTextClass(review.decision))}>
                  {review.decision}
                </span>
                <span className="text-ink3 tabular-nums">
                  {`${t('decision_ai.confidence', undefined, locale)} ${review.confidence_pct}%`}
                </span>
              </div>
            </div>

            <dl className="space-y-2 border-t border-line pt-2">
              <div>
                <dt className="text-xs text-ink3">
                  {t('decision_ai.actor', undefined, locale)}
                </dt>
                <dd className="font-code text-xs text-ink break-all">{review.actor}</dd>
              </div>
              <div>
                <dt className="text-xs text-ink3">
                  {t('decision_ai.model', undefined, locale)}
                </dt>
                <dd className="font-code text-xs text-ink">{review.model}</dd>
              </div>
              {review.fallback_reason && (
                <div>
                  <dt className="text-xs text-warn">
                    {t('decision_ai.fallback_reason', undefined, locale)}
                  </dt>
                  <dd className="mt-0.5 text-xs text-warn">
                    {review.fallback_reason}
                  </dd>
                </div>
              )}
            </dl>
          </div>

          <div className="rounded-lg border border-line bg-card p-3 text-sm">
            <div className="mb-2 font-semibold text-ink">
              {t('decision_ai.reasoning', undefined, locale)}
            </div>
            <p className="leading-relaxed text-ink whitespace-pre-wrap">{review.reasoning}</p>
          </div>

          {review.risk_checks.length > 0 && (
            <div className="rounded-lg border border-line bg-card p-3 text-sm">
              <div className="mb-2 font-semibold text-ink">
                {t('decision_ai.risk_checks', undefined, locale)}
              </div>
              <ul className="space-y-1">
                {review.risk_checks.map((chk, idx) => (
                  <li
                    key={`${idx}-${chk.slice(0, 20)}`}
                    className="rounded-md border border-line bg-bg px-2 py-1 text-xs text-ink2"
                  >
                    {chk}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {review.evidence_hash && <EvidenceHashBox hash={review.evidence_hash} locale={locale} />}
        </>
      )}

      {hasRecordedDecision && (
        <section
          aria-label={t('decision_ai.recorded_decision', undefined, locale)}
          className="rounded-lg border border-line bg-card p-3 text-sm space-y-2"
        >
          <div className="flex items-center gap-2 font-semibold text-ink">
            <UserCheck className="h-3.5 w-3.5 shrink-0 text-ink" />
            <span>{t('decision_ai.recorded_decision', undefined, locale)}</span>
          </div>
          <dl className="space-y-2 border-t border-line pt-2">
            {decidedBy && (
              <div>
                <dt className="text-xs text-ink3">
                  {t('decision_ai.decided_by', undefined, locale)}
                </dt>
                <dd className="font-code text-xs text-ink break-all">{decidedBy}</dd>
              </div>
            )}
            {decisionReason && (
              <div>
                <dt className="text-xs text-ink3">
                  {t('decision_ai.decision_reason', undefined, locale)}
                </dt>
                <dd className="mt-0.5 leading-relaxed text-ink whitespace-pre-wrap">
                  {decisionReason}
                </dd>
              </div>
            )}
          </dl>
        </section>
      )}
    </div>
  );
}
