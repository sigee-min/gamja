import { ApiError } from '@/lib/api';
import { t, type TranslationKey } from '@/lib/i18n';
import type {
  AutopilotApprovalCard,
  AutopilotContext,
  CircuitBreakerStatus,
  DecisionPrescription,
  Tier2AiReview,
  Tier2EvidenceDossier,
} from '@/lib/types';
import type { PilotInspectorTarget, PilotMessage, PilotWidgetProps } from './pilotTypes';

/** Maximum number of messages retained in a Pilot chat session transcript. */
export const PILOT_TRANSCRIPT_MAX_MESSAGES = 80;

export const DEFAULT_CIRCUIT_BREAKER: CircuitBreakerStatus = {
  count: 0,
  limit: 12,
  remaining: 12,
  tripped: false,
};

/**
 * Append a message to the bounded Pilot transcript, evicting the oldest entries
 * whenever the retained history would exceed `maxMessages`.
 */
export function appendBoundedPilotMessage(
  prev: readonly PilotMessage[],
  next: PilotMessage,
  maxMessages: number = PILOT_TRANSCRIPT_MAX_MESSAGES,
): PilotMessage[] {
  const cap = Math.max(1, Math.floor(maxMessages));
  if (prev.length < cap) {
    return [...prev, next];
  }
  return [...prev.slice(prev.length - cap + 1), next];
}

export function makePilotMessageId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
}

export function formatPilotApiError(
  err: unknown,
  label: string,
  unavailableText: string,
): string {
  return err instanceof ApiError ? `${label} (${err.status}).` : unavailableText;
}

export function buildAnalyzePayload(
  attachedTarget: AutopilotContext | null,
  activeViewLabel: string,
) {
  return attachedTarget
    ? {
        subject: attachedTarget.id,
        kind: attachedTarget.kind,
        severity: 'warning',
        summary: attachedTarget.summary || `On-demand analysis for ${attachedTarget.id}`,
      }
    : {
        severity: 'warning',
        summary: `On-demand cluster decision analysis (${activeViewLabel})`,
      };
}

export function formatAnalyzePrescriptionText(rx: DecisionPrescription): string {
  return `${rx.title} (${rx.prescription_id}) · ${rx.confidence_pct}% · ${rx.status}\n${rx.root_cause}\n${rx.recommended_action}`;
}

export interface TransientPilotDecisions {
  prescriptions?: readonly DecisionPrescription[];
  cards?: readonly AutopilotApprovalCard[];
}

export interface ResolvedDecisionPresentation {
  cardId: string | null;
  status: string;
  isPending: boolean;
  canConfirm: boolean;
  canInspect: boolean;
  dossier: Tier2EvidenceDossier | null;
  review: Tier2AiReview | null;
}

export function isPendingDecisionStatus(status: string | null | undefined): boolean {
  return status === 'pending' || status === 'pending_approval';
}

/**
 * Single authority for row, badge, chip, and inspector presentation derived
 * from the authoritative status snapshot. Both pending states agree on the
 * prescription status, while any non-pending transition on either record
 * immediately supersedes a stale pending state.
 */
export function resolveDecisionPresentation(
  card: AutopilotApprovalCard | null,
  prescription: DecisionPrescription | null,
): ResolvedDecisionPresentation {
  const cardId = card?.card_id ?? prescription?.approval_card_id ?? null;
  let status = '';
  if (prescription && card) {
    const rxPending = isPendingDecisionStatus(prescription.status);
    const cardPending = isPendingDecisionStatus(card.status);
    status = rxPending && !cardPending ? card.status : prescription.status;
  } else if (prescription) {
    status = prescription.status;
  } else if (card) {
    status = card.status;
  }
  const isPending = isPendingDecisionStatus(status);
  const dossier = card?.dossier ?? prescription?.dossier ?? null;
  const review = card?.ai_review ?? prescription?.ai_review ?? null;
  const canConfirm = Boolean(cardId && isPending);
  const canInspect = Boolean(
    card ||
      dossier ||
      review ||
      prescription?.tier === 'tier2_human_approval_required' ||
      cardId,
  );
  return {
    cardId,
    status,
    isPending,
    canConfirm,
    canInspect,
    dossier,
    review,
  };
}

function mergeTransientById<T>(
  base: readonly T[] | undefined,
  overrides: readonly T[] | undefined,
  getId: (item: T) => string,
): T[] {
  const baseList = base ?? [];
  if (!overrides || overrides.length === 0) {
    return [...baseList];
  }
  const overrideIds = new Set(overrides.map(getId));
  return [...overrides, ...baseList.filter((item) => !overrideIds.has(getId(item)))];
}

export interface PilotPrescriptionSnapshot {
  activePrescriptions: DecisionPrescription[];
  visiblePrescriptions: DecisionPrescription[];
  prescriptionsById: Map<string, DecisionPrescription>;
  prescriptionsByCardId: Map<string, DecisionPrescription>;
  cardsById: Map<string, AutopilotApprovalCard>;
  extraCards: AutopilotApprovalCard[];
  pendingCards: AutopilotApprovalCard[];
  pendingCount: number;
}

export function derivePrescriptionSnapshot(
  statusPrescriptions: readonly DecisionPrescription[] | undefined,
  statusCards: readonly AutopilotApprovalCard[] | undefined,
  transient?: TransientPilotDecisions | null,
): PilotPrescriptionSnapshot {
  const activePrescriptions = mergeTransientById(
    statusPrescriptions,
    transient?.prescriptions,
    (rx) => rx.prescription_id,
  ).sort((a, b) => (b.created_at_ms ?? 0) - (a.created_at_ms ?? 0));
  const visiblePrescriptions = activePrescriptions.slice(0, 6);
  const cards = mergeTransientById(statusCards, transient?.cards, (c) => c.card_id);
  const cardsById = new Map(cards.map((c) => [c.card_id, c]));
  const prescriptionsById = new Map<string, DecisionPrescription>();
  const prescriptionsByCardId = new Map<string, DecisionPrescription>();
  for (const rx of activePrescriptions) {
    prescriptionsById.set(rx.prescription_id, rx);
    if (rx.approval_card_id && !prescriptionsByCardId.has(rx.approval_card_id)) {
      prescriptionsByCardId.set(rx.approval_card_id, rx);
    }
  }

  const visibleCardIds = new Set(
    visiblePrescriptions.map((rx) => rx.approval_card_id).filter((id): id is string => Boolean(id)),
  );
  const extraCards = cards.filter((c) => !visibleCardIds.has(c.card_id));

  const linkedCardIds = new Set<string>();
  const countedPendingCardIds = new Set<string>();
  let pendingCount = 0;
  for (const rx of activePrescriptions) {
    const matchedCard = rx.approval_card_id ? (cardsById.get(rx.approval_card_id) ?? null) : null;
    if (rx.approval_card_id) {
      linkedCardIds.add(rx.approval_card_id);
    }
    const presentation = resolveDecisionPresentation(matchedCard, rx);
    if (presentation.isPending) {
      if (!rx.approval_card_id || !countedPendingCardIds.has(rx.approval_card_id)) {
        pendingCount += 1;
        if (rx.approval_card_id) {
          countedPendingCardIds.add(rx.approval_card_id);
        }
      }
    }
  }

  const pendingCards: AutopilotApprovalCard[] = [];
  for (const card of cards) {
    const matchedRx = prescriptionsByCardId.get(card.card_id) ?? null;
    const presentation = resolveDecisionPresentation(card, matchedRx);
    if (presentation.isPending) {
      pendingCards.push(card);
      if (!linkedCardIds.has(card.card_id)) {
        pendingCount += 1;
      }
    }
  }

  return {
    activePrescriptions,
    visiblePrescriptions,
    prescriptionsById,
    prescriptionsByCardId,
    cardsById,
    extraCards,
    pendingCards,
    pendingCount,
  };
}

export function resolveInspectorTarget(
  snapshot: PilotPrescriptionSnapshot,
  target: PilotInspectorTarget | null,
): { card: AutopilotApprovalCard | null; prescription: DecisionPrescription | null } {
  if (!target) {
    return { card: null, prescription: null };
  }
  const byPrescriptionId = target.prescriptionId
    ? snapshot.prescriptionsById.get(target.prescriptionId)
    : undefined;
  const byCardId = target.cardId
    ? snapshot.prescriptionsByCardId.get(target.cardId)
    : undefined;
  const prescription = byPrescriptionId ?? byCardId ?? null;
  const resolvedCardId = target.cardId ?? prescription?.approval_card_id ?? null;
  const card = resolvedCardId ? (snapshot.cardsById.get(resolvedCardId) ?? null) : null;
  return { card, prescription };
}

const CONFIRM_PROMPT_RE = /^(?:confirm|승인)\s+(\S+)$/i;
const REJECT_PROMPT_RE = /^(?:reject|거절)\s+(\S+)(?:\s+.*)?$/i;
const EXPLAIN_PROMPT_RE = /^explain\s+(\S+)$/i;

function isSuggestedPromptValidForSnapshot(
  prompt: string,
  snapshot: PilotPrescriptionSnapshot,
  pendingCardIds: ReadonlySet<string>,
): boolean {
  const trimmed = prompt.trim();
  if (!trimmed) {
    return false;
  }
  const confirmMatch = CONFIRM_PROMPT_RE.exec(trimmed);
  if (confirmMatch) {
    return pendingCardIds.has(confirmMatch[1]!);
  }
  const rejectMatch = REJECT_PROMPT_RE.exec(trimmed);
  if (rejectMatch) {
    return pendingCardIds.has(rejectMatch[1]!);
  }
  const explainMatch = EXPLAIN_PROMPT_RE.exec(trimmed);
  if (explainMatch) {
    return snapshot.prescriptionsById.has(explainMatch[1]!);
  }
  return true;
}

/** The prompts that are always offered. The words are sent as they are; only the label is translated. */
const BUILT_IN_PROMPTS: ReadonlyMap<string, TranslationKey> = new Map([
  ['Diagnose high tail latency', 'pilot.ask_latency'],
  ['Check durability & scrub status', 'pilot.ask_durability'],
]);

export function promptLabel(prompt: string, locale: PilotWidgetProps['locale']): string {
  const key = BUILT_IN_PROMPTS.get(prompt);
  return key ? t(key, undefined, locale) : prompt;
}

export function deriveSuggestedChips(
  snapshot: PilotPrescriptionSnapshot,
  prescriptionsOpen: boolean,
  attachedTarget: PilotWidgetProps['attachedTarget'],
  suggestedFromServer: string[],
  locale: PilotWidgetProps['locale'],
) {
  const confirmVerb = locale === 'ko' ? '승인' : 'confirm';
  const stripChipLabels = new Set<string>();
  if (prescriptionsOpen) {
    for (const rx of snapshot.visiblePrescriptions) {
      stripChipLabels.add(`Explain ${rx.prescription_id}`);
      const matchedCard = rx.approval_card_id
        ? (snapshot.cardsById.get(rx.approval_card_id) ?? null)
        : null;
      const presentation = resolveDecisionPresentation(matchedCard, rx);
      if (presentation.canConfirm && presentation.cardId) {
        stripChipLabels.add(`${confirmVerb} ${presentation.cardId}`);
        stripChipLabels.add(`confirm ${presentation.cardId}`);
      }
    }
  }

  const pendingCardIds = new Set(snapshot.pendingCards.map((c) => c.card_id));
  const reconciledServerPrompts = suggestedFromServer.filter((prompt) =>
    isSuggestedPromptValidForSnapshot(prompt, snapshot, pendingCardIds),
  );

  const suggestedChips = Array.from(
    new Set([
      ...(attachedTarget ? [`Inspect ${attachedTarget.id}`] : []),
      ...snapshot.pendingCards.slice(0, 2).map((c) => `${confirmVerb} ${c.card_id}`),
      ...snapshot.visiblePrescriptions.slice(0, 1).map((rx) => `Explain ${rx.prescription_id}`),
      ...reconciledServerPrompts,
      ...BUILT_IN_PROMPTS.keys(),
    ]),
  ).filter((chip) => !stripChipLabels.has(chip));

  return {
    confirmVerb,
    suggestedChips,
  };
}
