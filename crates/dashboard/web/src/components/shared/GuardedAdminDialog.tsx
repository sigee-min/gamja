import * as React from 'react';
import { AlertTriangle, Clock, ShieldAlert } from 'lucide-react';
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog';
import { Input } from '@/components/ui/input';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, executeAdminOp, RequestTimeoutError } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { AdminOpExecuteReply, AdminOpPreviewReply, ConsoleAdminOp } from '@/lib/types';

type ForbiddenProps<K extends PropertyKey> = { readonly [P in K]?: never };
type ServerOnlyKeys =
  | 'op' | 'preview' | 'csrfToken' | 'onExecuted' | 'expected_confirmation'
  | 'confirmation_token' | 'confirmation_digest' | 'expires_at' | 'ttl_seconds';
type LocalOnlyKeys =
  | 'action' | 'target' | 'impact' | 'expectedText' | 'localTimeoutMs'
  | 'onAcknowledge' | 'onAcknowledged' | 'reconciliationMessage';

export interface GuardedServerConfirmationProps extends ForbiddenProps<LocalOnlyKeys | 'onConfirmOverride'> {
  kind: 'server_confirmation';
  open: boolean;
  onOpenChange: (open: boolean) => void;
  op: ConsoleAdminOp;
  preview: AdminOpPreviewReply;
  csrfToken: string;
  onExecuted?: (reply: AdminOpExecuteReply) => void;
  onOutcomeUncertain?: () => void;
}

export interface GuardedLocalAcknowledgementProps extends ForbiddenProps<ServerOnlyKeys | 'onConfirmOverride'> {
  kind: 'local_acknowledgement';
  open: boolean;
  onOpenChange: (open: boolean) => void;
  action: string;
  target: string;
  impact: string;
  expectedText: string;
  localTimeoutMs: number;
  onAcknowledge: (signal: AbortSignal) => Promise<void>;
  onAcknowledged?: () => void;
  reconciliationMessage?: string;
  onOutcomeUncertain?: () => void;
}

export type GuardedAdminDialogProps = GuardedServerConfirmationProps | GuardedLocalAcknowledgementProps;

const localDeadlineMs = (timeoutMs: number) =>
  Number.isFinite(timeoutMs) && timeoutMs > 0 ? Date.now() + timeoutMs : null;
const remainingFromDeadline = (deadlineMs: number | null) =>
  deadlineMs === null ? 0 : Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
const serverRemainingSecs = (p: AdminOpPreviewReply) =>
  p.expires_at > 0 ? Math.max(0, p.expires_at - Math.floor(Date.now() / 1000)) : Math.max(0, p.ttl_seconds);

export function GuardedAdminDialog(props: GuardedAdminDialogProps) {
  const { open, onOpenChange, kind } = props;
  const isServer = kind === 'server_confirmation';
  const serverPreview = isServer ? props.preview : null;
  const localAction = isServer ? null : props.action;
  const localTarget = isServer ? null : props.target;
  const localExpectedText = isServer ? null : props.expectedText;
  const localTimeoutMs = isServer ? 0 : props.localTimeoutMs;

  const [confirmText, setConfirmText] = React.useState('');
  const action = useAsyncAction({
    mapError: (err) => {
      if (err instanceof RequestTimeoutError) return t(isServer ? 'op.err_timeout' : 'op.err_local_timeout');
      const denied = err instanceof ApiError && (err.status === 401 || err.status === 403);
      return t(isServer ? (denied ? 'op.err_permission' : 'op.err_rejected') : (denied ? 'op.err_local_permission' : 'op.err_local_failed'));
    },
  });
  const { reset: resetAction } = action;
  const localDeadlineRef = React.useRef<number | null>(open && !isServer ? localDeadlineMs(props.localTimeoutMs) : null);
  const [remainingSecs, setRemainingSecs] = React.useState(() =>
    !open ? 0 : isServer ? serverRemainingSecs(props.preview) : remainingFromDeadline(localDeadlineRef.current),
  );

  React.useLayoutEffect(() => {
    setConfirmText('');
    resetAction();
    if (!open) {
      localDeadlineRef.current = null;
      setRemainingSecs(0);
      return;
    }
    if (serverPreview) {
      localDeadlineRef.current = null;
      setRemainingSecs(serverRemainingSecs(serverPreview));
      const timer = setInterval(() => setRemainingSecs((prev) => (serverPreview.expires_at > 0 ? serverRemainingSecs(serverPreview) : Math.max(0, prev - 1))), 1000);
      return () => clearInterval(timer);
    }
    const deadline = localDeadlineMs(localTimeoutMs);
    localDeadlineRef.current = deadline;
    setRemainingSecs(remainingFromDeadline(deadline));
    if (deadline === null) return;
    const timer = setInterval(() => {
      const next = remainingFromDeadline(deadline);
      setRemainingSecs(next);
      if (next <= 0) clearInterval(timer);
    }, 1000);
    return () => clearInterval(timer);
  }, [open, kind, serverPreview, localAction, localTarget, localExpectedText, localTimeoutMs, resetAction]);

  const actionLabel = isServer ? props.preview.action : props.action;
  const targetLabel = isServer ? props.preview.target : props.target;
  const impactText = isServer ? props.preview.impact : props.impact;
  const expected = isServer ? props.preview.expected_confirmation : props.expectedText;
  const expired = remainingSecs <= 0;
  const busy = action.loading;
  const reconciliationMessage = isServer ? undefined : props.reconciliationMessage;
  const requiresReconciliation = action.timedOut || Boolean(reconciliationMessage);
  const error = reconciliationMessage ?? action.error;
  const canSubmit = !busy && !expired && !requiresReconciliation && expected.length > 0 && confirmText.trim() === expected;

  async function handleConfirm(event: React.MouseEvent<HTMLButtonElement>) {
    event.preventDefault();
    if (!canSubmit) return;
    const onError = (err: unknown) => {
      if (err instanceof RequestTimeoutError) props.onOutcomeUncertain?.();
    };
    if (props.kind === 'server_confirmation') {
      await action.run(
        (signal) => executeAdminOp(props.op, props.preview.confirmation_token, confirmText.trim(), props.csrfToken, { signal }),
        {
          onSuccess: (reply) => {
            onOpenChange(false);
            props.onExecuted?.(reply);
          },
          onError,
        },
      );
      return;
    }
    if (remainingFromDeadline(localDeadlineRef.current) <= 0) {
      setRemainingSecs(0);
      return;
    }
    await action.run((signal) => props.onAcknowledge(signal), {
      onSuccess: () => {
        props.onAcknowledged?.();
        onOpenChange(false);
      },
      onError,
    });
  }

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-danger" />
            <AlertDialogTitle>{t('op.confirm')}: <span className="font-code">{actionLabel}</span></AlertDialogTitle>
          </div>
          <AlertDialogDescription>{impactText}</AlertDialogDescription>
        </AlertDialogHeader>

        <div className="space-y-3">
          <div className={isServer ? 'rounded-lg border border-line bg-soft px-3 py-2 text-xs text-ink' : 'rounded-lg border border-warn-line bg-warn-bg px-3 py-2 text-xs text-warn-strong'}>
            {t(isServer ? 'op.assurance_server' : 'op.assurance_local')}
          </div>
          <div className="rounded-lg border border-line bg-canvas px-3.5 py-2.5 text-xs">
            <div className="flex items-center justify-between border-b border-line-soft py-1.5">
              <span className="text-muted">{t('op.target')}</span>
              <span className="font-code font-semibold text-ink">{targetLabel}</span>
            </div>
            {props.kind === 'server_confirmation' && (
              <div className="flex items-center justify-between border-b border-line-soft py-1.5">
                <span className="text-muted">{t('op.digest')}</span>
                <span className="font-code text-ink">{props.preview.confirmation_digest.slice(0, 16)}...</span>
              </div>
            )}
            <div className="flex items-center justify-between py-1.5">
              <span className="flex items-center gap-1 text-muted">
                <Clock className="h-3.5 w-3.5" />
                <span>{t(isServer ? 'op.token_ttl' : 'op.local_timeout')}</span>
              </span>
              <span className={expired ? 'tabular-nums font-semibold text-danger' : 'tabular-nums font-semibold text-ink'}>{remainingSecs}s</span>
            </div>
          </div>
          <div className="space-y-1.5">
            <label htmlFor="guarded-admin-confirm-input" className="block text-xs font-medium text-ink">
              {t('op.type_target')}: <code className="rounded bg-soft px-1.5 py-0.5 font-code text-ink">{expected}</code>
            </label>
            <Input id="guarded-admin-confirm-input" value={confirmText} onChange={(e) => setConfirmText(e.target.value)} placeholder={expected} autoComplete="off" spellCheck={false} disabled={busy} />
          </div>
          {(expired || error) && (
            <div role="alert" className={requiresReconciliation ? 'flex items-start gap-2 rounded-lg border border-warn-line bg-warn-bg px-3 py-2 text-xs text-warn-strong' : 'flex items-start gap-2 rounded-lg border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong'}>
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{requiresReconciliation ? error : expired ? t(isServer ? 'op.token_expired' : 'op.local_timeout_expired') : error}</span>
            </div>
          )}
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{t('op.cancel')}</AlertDialogCancel>
          <AlertDialogAction variant="danger" disabled={!canSubmit} loading={busy} onClick={handleConfirm}>{t('op.execute')}</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
