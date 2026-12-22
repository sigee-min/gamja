import { denialRoute } from '@/lib/denialRoute';
import { ApiError } from '@/lib/api/client';
import { t } from '@/lib/i18n';

export interface BrowserErrorProps {
  error: Error;
  title?: string;
}

const HEADINGS: Record<string, string> = {
  AccessDenied: 'userView.err_denied',
  ReadOnlyTransaction: 'userView.err_read_only',
  StatementTimeout: 'userView.err_timeout',
};

/** What the server refused, in its own words. A denied request is not a fault, so it is not red. */
export function BrowserError({ error, title }: BrowserErrorProps) {
  const api = error instanceof ApiError ? error : null;
  const denied = api?.status === 403 || api?.code === 'AccessDenied';
  const heading = title ?? t(HEADINGS[denied ? 'AccessDenied' : (api?.code ?? '')] ?? 'userView.err_request');
  return (
    <div
      role="alert"
      className={`space-y-1 rounded-md border px-3 py-2 text-sm text-ink2 wrap-anywhere ${denied ? 'border-control bg-card' : 'border-bad bg-bad-soft'}`}
    >
      <p className={`font-semibold ${denied ? 'text-ink' : 'text-bad'}`}>{heading}</p>
      <p>{error.message}</p>
      {api?.requestId && (
        <p className="text-xs">
          {t('state.request_id', { id: api.requestId })}
          {(denied || api.denialId) && (
            <>
              {' '}
              <a
                className="inline-flex min-h-6 items-center text-sm text-accent underline phone:min-h-11"
                href={denialRoute(api.denialId ?? api.requestId)}
              >
                {t('userView.why_denied')}
              </a>
            </>
          )}
        </p>
      )}
    </div>
  );
}
