import * as React from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useController } from '@/hooks/useConsolePolling';
import { t, type TranslationKey } from '@/lib/i18n';

/** Stands where a part would be that only a controller gives. A part of a page has a title. */
export function NeedsController({ title, says }: { title?: string; says: TranslationKey }) {
  return (
    <Card>
      {title && (
        <CardHeader>
          <CardTitle>{title}</CardTitle>
        </CardHeader>
      )}
      <CardContent>
        <p className="text-ink2">{t(says)}</p>
      </CardContent>
    </Card>
  );
}

/**
 * A page that a controller answers as a whole. Without one it is not mounted, so it asks for
 * nothing; for another controller it starts again, without any answer of the one before.
 */
export function ControllerPage({ says, children }: React.PropsWithChildren<{ says: TranslationKey }>) {
  const controller = useController();
  if (controller === null) return <NeedsController says={says} />;
  return <React.Fragment key={controller}>{children}</React.Fragment>;
}
