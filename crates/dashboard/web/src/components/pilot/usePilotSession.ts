import * as React from 'react';
import { useNotifications } from '@/components/shared/notifications';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import {
  askAutopilot,
  RequestTimeoutError,
  runAutopilotDecide,
  setDecisionAiMode,
} from '@/lib/api';
import { t } from '@/lib/i18n';
import type {
  AutopilotApprovalCard,
  AutopilotStatus,
  CircuitBreakerStatus,
  DecisionPrescription,
  Tier2ApprovalMode,
} from '@/lib/types';
import {
  appendBoundedPilotMessage,
  buildAnalyzePayload,
  DEFAULT_CIRCUIT_BREAKER,
  derivePrescriptionSnapshot,
  deriveSuggestedChips,
  formatAnalyzePrescriptionText,
  makePilotMessageId,
  mergeTransientById,
  resolveInspectorTarget,
} from './pilotDerivedState';
import {
  normalizeTier2Mode,
  type PilotInspectorTarget,
  type PilotMessage,
  type PilotWidgetProps,
} from './pilotTypes';

const MAX_TRANSIENT_DECISIONS = 16;

interface AnchoredTransientDecisions {
  generation: number;
  prescriptions: DecisionPrescription[];
  cards: AutopilotApprovalCard[];
}

export function usePilotSession({
  autopilotStatus,
  activeViewLabel,
  attachedTarget,
  open,
  onAfterAction,
  csrfToken,
  locale,
}: PilotWidgetProps) {
  const [messages, setMessages] = React.useState<PilotMessage[]>([]);
  const [prescriptionsOpen, setPrescriptionsOpen] = React.useState(true);
  const [suggestedFromServer, setSuggestedFromServer] = React.useState<string[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [analyzing, setAnalyzing] = React.useState(false);
  const [tier2Mode, setTier2Mode] = React.useState<Tier2ApprovalMode>(() =>
    normalizeTier2Mode(autopilotStatus?.tier2_approval_mode),
  );
  const [breakerStatus, setBreakerStatus] = React.useState<CircuitBreakerStatus | null>(
    () => autopilotStatus?.circuit_breaker ?? null,
  );
  const { done, failed } = useNotifications();
  const modeAction = useAsyncAction();
  const { reset: resetModeAction } = modeAction;
  const modeBusy = modeAction.loading;
  const [inspectorTarget, setInspectorTarget] = React.useState<PilotInspectorTarget | null>(null);
  const [transient, setTransient] = React.useState<AnchoredTransientDecisions | null>(null);
  const statusSnapshotRef = React.useRef<{
    status: AutopilotStatus | null;
    generation: number;
  }>({ status: autopilotStatus, generation: 0 });
  if (statusSnapshotRef.current.status !== autopilotStatus) {
    statusSnapshotRef.current = {
      status: autopilotStatus,
      generation: statusSnapshotRef.current.generation + 1,
    };
  }
  const currentStatusGeneration = statusSnapshotRef.current.generation;
  const scrollEndRef = React.useRef<HTMLDivElement>(null);
  const promptReq = useLatestRequest();
  const analyzeReq = useLatestRequest();

  React.useLayoutEffect(() => {
    // A new authoritative snapshot supersedes local mode state, even if the mode
    // string is unchanged from the previous poll.
    setTier2Mode(normalizeTier2Mode(autopilotStatus?.tier2_approval_mode));
  }, [autopilotStatus]);

  React.useLayoutEffect(() => {
    if (open || !modeBusy) return;
    resetModeAction();
    setTier2Mode(normalizeTier2Mode(statusSnapshotRef.current.status?.tier2_approval_mode));
    // Closing aborts observation of the mutation, not necessarily its server commit.
    void onAfterAction();
  }, [open, modeBusy, resetModeAction, onAfterAction]);

  React.useEffect(() => {
    setBreakerStatus(autopilotStatus?.circuit_breaker ?? null);
  }, [autopilotStatus?.circuit_breaker]);

  // Any newer authoritative status snapshot supersedes transient local responses.
  React.useEffect(() => {
    setTransient((prev) =>
      prev && prev.generation === currentStatusGeneration ? prev : null,
    );
  }, [currentStatusGeneration]);

  React.useEffect(() => {
    if (!open) return;
    scrollEndRef.current?.scrollIntoView?.({ behavior: 'smooth' });
  }, [messages, open]);

  const recordTransientDecisions = React.useCallback(
    (
      update: {
        prescriptions?: DecisionPrescription[];
        cards?: AutopilotApprovalCard[];
      },
      requestGeneration: number,
    ) => {
      const incomingRx = update.prescriptions ?? [];
      const incomingCards = update.cards ?? [];
      if (incomingRx.length === 0 && incomingCards.length === 0) {
        return;
      }
      // Drop late responses whose originating status snapshot was already superseded.
      if (statusSnapshotRef.current.generation !== requestGeneration) {
        return;
      }
      setTransient((prev) => {
        const current = prev && prev.generation === requestGeneration ? prev : null;
        return {
          generation: requestGeneration,
          prescriptions: mergeTransientById(
            current?.prescriptions,
            incomingRx,
            (rx) => rx.prescription_id,
            MAX_TRANSIENT_DECISIONS,
          ),
          cards: mergeTransientById(
            current?.cards,
            incomingCards,
            (card) => card.card_id,
            MAX_TRANSIENT_DECISIONS,
          ),
        };
      });
    },
    [],
  );

  async function handleTier2ModeChange(nextMode: Tier2ApprovalMode) {
    if (modeBusy || nextMode === tier2Mode) return;
    const operation = {
      action: t('opsView.pilot.risky_actions', undefined, locale),
      target: t(`decision_ai.mode_${nextMode}`, undefined, locale),
    };
    const generation = statusSnapshotRef.current.generation;
    await modeAction.run(
      (signal) => setDecisionAiMode(nextMode, csrfToken, { signal }),
      {
        onSuccess: (value) => {
          done(operation);
          if (statusSnapshotRef.current.generation === generation) {
            setTier2Mode(normalizeTier2Mode(value.tier2_approval_mode));
            if (value.circuit_breaker) {
              setBreakerStatus(value.circuit_breaker);
            }
          }
          void onAfterAction();
        },
        onError: (err) => {
          failed(operation, err);
          setTier2Mode(normalizeTier2Mode(statusSnapshotRef.current.status?.tier2_approval_mode));
          if (err instanceof RequestTimeoutError) {
            void onAfterAction();
          }
        },
      },
    );
  }

  const openInspector = React.useCallback((target: PilotInspectorTarget) => {
    setInspectorTarget(target);
  }, []);

  const setDrawerOpen = React.useCallback((nextOpen: boolean) => {
    if (!nextOpen) {
      setInspectorTarget(null);
    }
  }, []);

  async function sendPrompt(promptText: string) {
    const trimmed = promptText.trim();
    if (!trimmed || busy) return;

    const operation = {
      action: t('autopilot.ask_submit', undefined, locale),
      target: attachedTarget?.id,
    };
    const requestGeneration = statusSnapshotRef.current.generation;
    setMessages((prev) =>
      appendBoundedPilotMessage(prev, {
        id: makePilotMessageId('u'),
        role: 'user',
        text: trimmed,
      }),
    );
    setBusy(true);

    await promptReq.run(
      () => askAutopilot(trimmed, csrfToken, attachedTarget),
      (reply) => {
        const isSameGeneration = statusSnapshotRef.current.generation === requestGeneration;
        if (isSameGeneration && Array.isArray(reply.suggested_prompts)) {
          setSuggestedFromServer(
            reply.suggested_prompts.filter((p) => typeof p === 'string' && p.trim().length > 0),
          );
        }
        const returnedCards = [
          ...(reply.card ? [reply.card] : []),
          ...(Array.isArray(reply.blocked_cards) ? reply.blocked_cards : []),
        ];
        if (returnedCards.length > 0) {
          recordTransientDecisions({ cards: returnedCards }, requestGeneration);
        }
        const assistantMsg: PilotMessage = {
          id: makePilotMessageId('a'),
          role: 'assistant',
          text: reply.answer || '-',
          model: reply.model_used,
          escalated: reply.escalated_to_deep,
          steps: reply.steps_taken,
          auditSeq: reply.audit_seq ?? null,
          decisionStatus: reply.decision_status ?? null,
        };
        setMessages((prev) => appendBoundedPilotMessage(prev, assistantMsg));
        void onAfterAction();
      },
      (err) => {
        failed(operation, err);
        setMessages((prev) =>
          appendBoundedPilotMessage(prev, {
            id: makePilotMessageId('e'),
            role: 'assistant',
            text: t('pilot.no_answer', undefined, locale),
          }),
        );
      },
      () => setBusy(false),
    );
  }

  async function handleRunAnalyze() {
    if (busy || analyzing) return;
    const operation = {
      action: t('autopilot.analyze', undefined, locale),
      target: attachedTarget?.id ?? activeViewLabel,
    };
    const requestGeneration = statusSnapshotRef.current.generation;
    setAnalyzing(true);

    await analyzeReq.run(
      () => runAutopilotDecide(buildAnalyzePayload(attachedTarget, activeViewLabel), csrfToken),
      (evalResult) => {
        const isSameGeneration = statusSnapshotRef.current.generation === requestGeneration;
        recordTransientDecisions(
          {
            prescriptions: evalResult?.prescription ? [evalResult.prescription] : [],
            cards: Array.isArray(evalResult?.blocked_cards) ? evalResult.blocked_cards : [],
          },
          requestGeneration,
        );
        if (isSameGeneration && evalResult?.tier2_approval_mode) {
          setTier2Mode(normalizeTier2Mode(evalResult.tier2_approval_mode));
        }
        if (isSameGeneration && evalResult?.circuit_breaker) {
          setBreakerStatus(evalResult.circuit_breaker);
        }
        if (evalResult?.prescription) {
          const rx = evalResult.prescription;
          setMessages((prev) =>
            appendBoundedPilotMessage(prev, {
              id: makePilotMessageId('d'),
              role: 'assistant',
              text: formatAnalyzePrescriptionText(rx),
              model: 'native-decision-engine',
              auditSeq: rx.audit_seq,
              decisionStatus: rx.status,
            }),
          );
        }
        setPrescriptionsOpen(true);
        void onAfterAction();
      },
      (err) => failed(operation, err),
      () => setAnalyzing(false),
    );
  }

  const activeTransient =
    transient && transient.generation === currentStatusGeneration ? transient : null;

  const prescriptionSnapshot = React.useMemo(
    () =>
      derivePrescriptionSnapshot(
        autopilotStatus?.prescriptions,
        autopilotStatus?.cards,
        activeTransient,
      ),
    [autopilotStatus?.prescriptions, autopilotStatus?.cards, activeTransient],
  );

  const inspected = React.useMemo(
    () => resolveInspectorTarget(prescriptionSnapshot, inspectorTarget),
    [prescriptionSnapshot, inspectorTarget],
  );

  const chipState = React.useMemo(
    () =>
      deriveSuggestedChips(
        prescriptionSnapshot,
        prescriptionsOpen,
        attachedTarget,
        suggestedFromServer,
        locale,
      ),
    [prescriptionSnapshot, prescriptionsOpen, attachedTarget, suggestedFromServer, locale],
  );

  return {
    messages,
    prescriptionsOpen,
    setPrescriptionsOpen,
    busy,
    analyzing,
    tier2Mode,
    modeBusy,
    effectiveBreaker: breakerStatus ?? DEFAULT_CIRCUIT_BREAKER,
    drawerOpen: inspectorTarget !== null,
    setDrawerOpen,
    inspectedCard: inspected.card,
    inspectedRx: inspected.prescription,
    scrollEndRef,
    handleTier2ModeChange,
    openInspector,
    sendPrompt,
    handleRunAnalyze,
    ...prescriptionSnapshot,
    ...chipState,
  };
}
