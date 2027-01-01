import { Copy } from 'lucide-react';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { Button, type ButtonProps } from '@/components/ui/button';
import { IconButton } from '@/components/ui/icon-button';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import type { Resource } from '@/hooks/useResource';
import { t } from '@/lib/i18n';
import type { Locale, ProjectionRef, ProjectionSource } from '@/lib/types';

export function formatProjectionSource(source: ProjectionSource): string {
  if (source.kind === 's3_bucket') {
    return source.prefix ? `s3://${source.bucket}/${source.prefix}` : `s3://${source.bucket}`;
  }
  return `oci://${source.repository}:${source.reference}`;
}

interface UnmountProps extends Pick<ButtonProps, 'aria-label' | 'icon'> {
  projection: ProjectionRef;
  locale?: Locale;
  resource: Pick<Resource<unknown>, 'status' | 'refreshing'>;
  busy: boolean;
  onUnmount: (projectionId: string) => void;
}

export function ProjectionCopyButton({ projection, locale }: Pick<UnmountProps, 'projection' | 'locale'>) {
  const { copy } = useCopyToClipboard();
  return (
    <IconButton
      icon={Copy}
      label={t('projections.copy_export', undefined, locale)}
      aria-label={t('projections.copy_export_label', { id: projection.projection_id }, locale)}
      onClick={() => void copy(projection.export_path)}
    />
  );
}

/** Asks before it unmounts, and only while the row is known to be current. */
export function ProjectionUnmountButton(props: UnmountProps) {
  const { projection, locale, resource, busy, onUnmount, ...button } = props;
  const { projection_id: id, export_path: path, source } = projection;
  const disabled = busy || resource.status !== 'ready' || resource.refreshing;
  return (
    <ActionConfirmation
      action="projection"
      params={{ id, path, source: formatProjectionSource(source) }}
      disabled={disabled}
      onConfirm={() => onUnmount(id)}
    >
      {(ask) => (
        <Button
          {...button}
          variant="ghost"
          size="sm"
          className="text-ink3 hover:text-bad"
          onClick={ask}
          disabled={disabled}
        >
          {t('projections.unmount', undefined, locale)}
        </Button>
      )}
    </ActionConfirmation>
  );
}
