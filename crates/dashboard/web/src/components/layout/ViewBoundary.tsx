import { AlertCircle, RefreshCw } from 'lucide-react';
import * as React from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { t } from '@/lib/i18n';

class ViewImportError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : typeof cause === 'string' ? cause : '', {
      cause,
    });
  }
}

/** Mark loader failures at their source, retaining React.lazy's concrete view type. */
export function lazyView<View extends React.ComponentType<any>>(
  load: () => Promise<{ default: View }>,
): React.LazyExoticComponent<View> {
  return React.lazy<View>(async () => {
    try {
      return await load();
    } catch (cause) {
      throw new ViewImportError(cause);
    }
  });
}

export function ViewLoadingFallback() {
  return (
    <Card aria-busy="true">
      <CardContent className="flex items-center gap-3 p-6 text-sm text-ink3">
        <RefreshCw className="h-3.5 w-3.5 animate-spin text-ink3" />
        <span>{t('view.loading')}</span>
      </CardContent>
    </Card>
  );
}

interface ViewErrorBoundaryProps {
  resetKey: string;
  onReset?: () => void;
  children: React.ReactNode;
}

interface ViewErrorBoundaryState {
  error: Error | null;
}

export class ViewErrorBoundary extends React.Component<
  ViewErrorBoundaryProps,
  ViewErrorBoundaryState
> {
  state: ViewErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ViewErrorBoundaryState {
    return { error };
  }

  componentDidUpdate(prevProps: ViewErrorBoundaryProps) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error !== null) {
      this.setState({ error: null });
    }
  }

  private handleReset = () => {
    if (this.state.error instanceof ViewImportError) {
      // React.lazy caches the rejection, and the browser may cache the failed
      // import for this document. Reload the current URL (including its hash)
      // only on explicit user request, rather than retrying the same rejection.
      window.location.reload();
      return;
    }
    this.setState({ error: null });
    this.props.onReset?.();
  };

  render() {
    if (this.state.error) {
      const needsReload = this.state.error instanceof ViewImportError;
      return (
        <Card role="alert">
          <CardContent className="flex flex-col gap-3 p-6 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-bad" />
              <div className="space-y-1">
                <div className="text-sm font-semibold text-ink">
                  {needsReload ? t('view.load_failed', 'View failed to load') : t('view.render_failed')}
                </div>
                <div className="font-code text-sm text-ink3">
                  {this.state.error.message ||
                    (needsReload
                      ? t('view.load_failed_desc', 'Reload the page to retry loading this view.')
                      : t('view.render_failed_desc'))}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button variant="secondary" size="sm" onClick={this.handleReset} icon={RefreshCw}>
                {needsReload ? t('view.reload_page', 'Reload page') : t('state.retry')}
              </Button>
            </div>
          </CardContent>
        </Card>
      );
    }
    return this.props.children;
  }
}
