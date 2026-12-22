import type { ReactNode } from 'react';
import { GamjaBrand } from '@/components/brand/GamjaBrand';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';

/** The page around everything that happens before a session is ready. */
export function EntryPage({
  title,
  footer,
  children,
}: {
  title: string;
  footer?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="flex min-h-dvh flex-col items-center px-4">
      <main className="my-auto w-full max-w-[22rem] space-y-4 py-12">
        <GamjaBrand className="mb-8" />
        <h1 className="text-xl font-semibold">{title}</h1>
        {children}
      </main>
      {footer && <footer className="flex gap-2 pb-6">{footer}</footer>}
    </div>
  );
}

export function BootStatusCard({
  title,
  hint,
  onRetry,
}: {
  title: string;
  hint?: string;
  onRetry?: () => void;
}) {
  return (
    <EntryPage title={title}>
      {hint && <p className="text-sm text-ink2">{hint}</p>}
      {onRetry && (
        <Button variant="primary" onClick={onRetry}>
          {t('state.try_again')}
        </Button>
      )}
    </EntryPage>
  );
}
