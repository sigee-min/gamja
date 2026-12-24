import { ApiError, classifyLoadError } from '@/lib/api';
import { t } from '@/lib/i18n';
import { isAbortError } from '@/lib/polling';
import type { Notice, NoticeRow } from './model';

/** What a person has started, as it was when they started it. */
export interface Operation {
  /** The words of its button, e.g. "Delete webhook". */
  action: string;
  target?: string;
  mode?: string;
  /** Changes nothing, e.g. a preview, a query or a test. */
  reads?: boolean;
}

/** What is known about its end. */
export type Outcome = Pick<Notice, 'audit' | 'note' | 'detail' | 'rows' | 'link'>;

export function doneNotice({ action, target, mode }: Operation, outcome: Outcome = {}): Notice {
  return { tone: 'success', title: t('notify.done', { action }), target, mode, ...outcome };
}

/** The words of the server; the client has its own only for an answer without any. */
function serverText(error: unknown): string | undefined {
  if (!(error instanceof Error)) return typeof error === 'string' ? error : undefined;
  return error instanceof ApiError && error.message === new ApiError(error.status).message
    ? error.code
    : error.message;
}

function answerOf(error: unknown, rows: readonly NoticeRow[] = []): Pick<Notice, 'denialId' | 'rows'> {
  if (!(error instanceof ApiError)) return { rows };
  const { status, requestId, denialId = error.code === 'AccessDenied' ? requestId : undefined } = error;
  return {
    denialId,
    rows: [
      ...rows,
      ['HTTP', String(status)],
      ...(requestId && !denialId ? [[t('notify.request_id'), requestId] as const] : []),
    ],
  };
}

/**
 * How an operation failed, or null if it was only cancelled. Only what the server itself refused
 * is called refused; of everything else, a part may have taken effect.
 */
export function failedNotice(
  { action, target, mode, reads }: Operation,
  error: unknown,
  outcome: Outcome = {},
): Notice | null {
  if (isAbortError(error)) return null;
  const of = { target, mode };
  if (error && classifyLoadError(error) === 'network') {
    return {
      tone: 'warning',
      title: t('notify.no_answer', { action }),
      ...of,
      note: reads ? undefined : t('notify.may_have_run'),
      ...outcome,
    };
  }
  const refused = error instanceof ApiError && error.status < 500;
  return {
    tone: 'error',
    title: t(refused ? 'notify.refused' : 'notify.failed', { action }),
    ...of,
    note: refused || reads ? undefined : t('notify.partial'),
    detail: serverText(error),
    ...outcome,
    ...answerOf(error, outcome.rows),
  };
}

/** Every load that got no answer tells the same: one card speaks for all of them. */
export function loadFailedNotice(error: Error, subject?: string): Notice & { key: string } {
  const kind = classifyLoadError(error);
  if (kind === 'network') return { key: 'connection', tone: 'error', title: t('notify.unreachable') };
  const key = kind === 'forbidden' ? 'state.denied' : 'state.load_failed';
  return {
    key: JSON.stringify([subject, kind, error instanceof ApiError && error.status, serverText(error)]),
    tone: kind === 'forbidden' ? 'warning' : 'error',
    title: subject ? t(key, { subject }) : t(`${key}_generic`),
    detail: serverText(error) ?? t(`state.error.${kind}`),
    ...answerOf(error),
  };
}
