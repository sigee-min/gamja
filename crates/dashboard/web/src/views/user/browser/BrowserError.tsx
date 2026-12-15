import { AlertCircle } from 'lucide-react';
import { denialRoute } from '@/lib/denialRoute';
import { ApiError } from '@/lib/api/client';

export interface BrowserErrorProps {
  error: Error;
  title?: string;
}

export function BrowserError({ error, title }: BrowserErrorProps) {
  const apiErr = error instanceof ApiError ? error : null;
  const heading =
    title ??
    (apiErr?.code === 'AccessDenied' || apiErr?.status === 403
      ? 'Access denied'
      : apiErr?.code === 'ReadOnlyTransaction'
        ? 'Read-only transaction'
        : apiErr?.code === 'StatementTimeout'
          ? 'Statement timed out'
          : 'Request failed');

  return (
    <div
      role="alert"
      className="flex items-start gap-2.5 rounded-lg border border-danger-line bg-danger-bg px-3.5 py-3 text-sm text-danger-strong"
    >
      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-danger" />
      <div className="min-w-0 flex-1 space-y-1">
        <div className="font-medium">{heading}</div>
        <div className="text-xs break-words">{error.message}</div>
        {apiErr?.requestId && (
          <div className="font-code text-2xs text-danger-strong">
            Request ID: {apiErr.requestId}
            {(apiErr.status === 403 || apiErr.denialId) && (
              <a className="ml-2 underline" href={denialRoute(apiErr.denialId ?? apiErr.requestId)}>
                Debug denial
              </a>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
