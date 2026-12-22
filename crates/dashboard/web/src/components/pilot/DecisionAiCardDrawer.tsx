import * as React from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { StaleNotice } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import type { SyncState } from '@/hooks/useConsolePolling';
import {
  ApiError,
  approveAutopilotCard,
  rejectAutopilotCard,
  RequestTimeoutError,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AutopilotApprovalCard, DecisionPrescription, Locale } from '@/lib/types';
import { DossierPanel } from './decision-ai/DossierPanel';
import { ReviewPanel } from './decision-ai/ReviewPanel';
import { resolveDecisionPresentation } from './pilotDerivedState';

export interface DecisionAiCardDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  card: AutopilotApprovalCard | null;
  prescription: DecisionPrescription | null;
  autopilotSync?: SyncState;
  locale: Locale;
  csrfToken: string;
  onAfterDecision?: () => void;
}

interface UnresolvedDecision {
  message: string;
  afterSequence: number | undefined;
}

export function DecisionAiCardDrawer({
  open,
  onOpenChange,
  card,
  prescription,
  autopilotSync,
  locale,
  csrfToken,
  onAfterDecision,
}: DecisionAiCardDrawerProps) {
  const decisionAction = useAsyncAction();
  const { reset: resetDecision } = decisionAction;
  const busy = decisionAction.loading;
  const [unresolvedByCard, setUnresolvedByCard] = React.useState<ReadonlyMap<string, UnresolvedDecision>>(
    () => new Map(),
  );

  React.useLayoutEffect(() => {
    resetDecision();
  }, [open, card?.card_id, prescription?.prescription_id, resetDecision]);

  // Only successful snapshots from a request started after the timeout can
  // reconcile that particular decision, including when React batches updates.
  React.useLayoutEffect(() => {
    const sequence = autopilotSync?.requestOrder?.sequence;
    if (autopilotSync?.status !== 'live' || sequence === undefined) return;
    setUnresolvedByCard((prev) => {
      if (prev.size === 0) return prev;
      const remaining = new Map(prev);
      for (const [id, unresolved] of prev) {
        if (unresolved.afterSequence !== undefined && sequence > unresolved.afterSequence) {
          remaining.delete(id);
        }
      }
      return remaining.size === prev.size ? prev : remaining;
    });
  }, [autopilotSync]);

  const { dossier, review, cardId, status, canConfirm } = resolveDecisionPresentation(
    card,
    prescription,
  );
  const unresolvedMessage = cardId ? unresolvedByCard.get(cardId)?.message : undefined;
  const errorMsg = unresolvedMessage ?? decisionAction.error;
  const outcomeUncertain = Boolean(unresolvedMessage) || decisionAction.timedOut;
  const canSubmit = canConfirm && !busy && !unresolvedMessage;
  const titleText = prescription?.title ?? card?.action_name ?? t('decision_ai.card_fallback_title', undefined, locale);

  async function handleDecision(kind: 'approve' | 'reject') {
    if (!cardId || !canSubmit) return;
    await decisionAction.run(
      (signal) =>
        kind === 'approve'
          ? approveAutopilotCard(cardId, csrfToken, { signal })
          : rejectAutopilotCard(
              cardId,
              'Rejected by administrator via Decision AI inspector',
              csrfToken,
              { signal },
            ),
      {
        mapError: (err) => {
          if (err instanceof RequestTimeoutError) {
            return t(
              kind === 'approve' ? 'decision_ai.approve_timeout' : 'decision_ai.reject_timeout',
              undefined,
              locale,
            );
          }
          return err instanceof ApiError
            ? t(
                kind === 'approve' ? 'decision_ai.approve_failed_status' : 'decision_ai.reject_failed_status',
                { status: err.status },
                locale,
              )
            : t(kind === 'approve' ? 'decision_ai.approve_failed' : 'decision_ai.reject_failed', undefined, locale);
        },
        onSuccess: () => {
          onAfterDecision?.();
          onOpenChange(false);
        },
        onError: (err, message) => {
          if (err instanceof RequestTimeoutError) {
            // Capture the controller's live start fence, not the last rendered
            // snapshot, before requesting the reconciliation read.
            const afterSequence = autopilotSync?.requestOrder?.getCurrentSequence();
            setUnresolvedByCard((prev) => new Map(prev).set(cardId, { message, afterSequence }));
            onAfterDecision?.();
          }
        },
      },
    );
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full max-w-4xl">
        <SheetHeader>
          <div className="flex flex-wrap items-center gap-2">
            <SheetTitle>{t('decision_ai.drawer_title', undefined, locale)}</SheetTitle>
            <StatusLabel state={status} />
            {cardId && (
              <span className="font-code text-xs text-ink3">{cardId}</span>
            )}
          </div>
          <SheetDescription>
            {`${titleText} (${t('decision_ai.drawer_desc', undefined, locale)})`}
          </SheetDescription>
        </SheetHeader>

        <SheetBody>
          {autopilotSync?.status === 'error' && autopilotSync.error && (
            <StaleNotice
              error={autopilotSync.error}
              subject={t('autopilot.title', undefined, locale)}
              updatedAt={autopilotSync.updatedAt}
              onRetry={unresolvedMessage ? undefined : onAfterDecision}
              className="mb-3"
            />
          )}
          {errorMsg && (
            <div
              role="alert"
              className={
                outcomeUncertain
                  ? 'mb-3 rounded-lg border border-warn bg-warn-soft px-3 py-2 text-xs text-warn'
                  : 'mb-3 rounded-lg border border-bad bg-bad-soft px-3 py-2 text-xs text-bad'
              }
            >
              {errorMsg}
              {unresolvedMessage && onAfterDecision && (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  className="mt-2"
                  onClick={onAfterDecision}
                >
                  {t('nav.refresh', undefined, locale)}
                </Button>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <section aria-label={t('decision_ai.dossier_section', undefined, locale)} className="space-y-2">
              <h3 className="text-sm font-semibold text-ink3">
                {t('decision_ai.dossier_section', undefined, locale)}
              </h3>
              <DossierPanel dossier={dossier} locale={locale} />
            </section>

            <section aria-label={t('decision_ai.review_section', undefined, locale)} className="space-y-2">
              <h3 className="text-sm font-semibold text-ink3">
                {t('decision_ai.review_section', undefined, locale)}
              </h3>
              <ReviewPanel review={review} card={card} locale={locale} />
            </section>
          </div>
        </SheetBody>

        {cardId && canConfirm && (
          <SheetFooter>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={!canSubmit}
              onClick={() => void handleDecision('reject')}
            >
              {t('decision_ai.reject_card', undefined, locale)}
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              disabled={!canSubmit}
              onClick={() => void handleDecision('approve')}
            >
              {t('decision_ai.approve_card', undefined, locale)}
            </Button>
          </SheetFooter>
        )}
      </SheetContent>
    </Sheet>
  );
}
