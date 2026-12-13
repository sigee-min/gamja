import { DownloadLink } from '@/components/user/DownloadLink';
import { TableStateRow } from '@/components/shared/state';
import { ChevronRight, Download, Files, Folder, Link2, Trash2 } from 'lucide-react';
import { IconButton } from '@/components/ui/icon-button';
import { TableCell, TableRow } from '@/components/ui/table';
import { byteText, formatUnixUtc } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { BucketObject, Locale } from '@/lib/types';

export type ObjectRow =
  | { kind: 'prefix'; name: string; fullPrefix: string }
  | { kind: 'object'; name: string; obj: BucketObject };

export interface ObjectBrowserRowsProps {
  rows: ObjectRow[];
  emptyMessage: string;
  selectedBucket: string;
  loadingObjects: boolean;
  objectsError: Error | null;
  locale: Locale;
  onRetry: () => void;
  onNavigatePrefix: (nextPrefix: string) => void;
  onCopyObject: (obj: BucketObject) => void;
  onPresignObject: (obj: BucketObject) => void;
  onDeleteObject: (obj: BucketObject) => void;
}

export function ObjectBrowserRows({
  rows,
  emptyMessage,
  selectedBucket,
  loadingObjects,
  objectsError,
  locale,
  onRetry,
  onNavigatePrefix,
  onCopyObject,
  onPresignObject,
  onDeleteObject,
}: ObjectBrowserRowsProps) {
  if (rows.length === 0) {
    return (
      <TableStateRow
        colSpan={4}
        subject={t('user.objects', undefined, locale)}
        loading={loadingObjects}
        error={objectsError}
        emptyMessage={emptyMessage}
        onRetry={onRetry}
      />
    );
  }

  return (
    <>
      {rows.map((row) =>
        row.kind === 'prefix' ? (
          <TableRow key={`p-${row.fullPrefix}`}>
            <TableCell colSpan={4}>
              <button
                type="button"
                onClick={() => onNavigatePrefix(row.fullPrefix)}
                className="inline-flex items-center gap-2 font-code text-xs font-medium text-ink hover:underline"
              >
                <Folder className="h-3.5 w-3.5 text-muted" />
                <span>{row.name}</span>
                <ChevronRight className="h-3.5 w-3.5 text-muted" />
              </button>
            </TableCell>
          </TableRow>
        ) : (
          <TableRow key={`o-${row.obj.key}`}>
            <TableCell className="font-code text-xs">{row.name}</TableCell>
            <TableCell className="text-xs tabular-nums">
              {byteText(row.obj.size)}
            </TableCell>
            <TableCell className="text-xs tabular-nums text-muted">
              {formatUnixUtc(row.obj.modified_unix_seconds)}
            </TableCell>
            <TableCell className="text-right">
              <div className="inline-flex items-center gap-1">
                {row.obj.version && (
                  <DownloadLink name={row.name}
                    href={`/console/api/user/objects/download?${new URLSearchParams({
                      share: selectedBucket,
                      path: row.obj.key,
                      version: row.obj.version,
                    }).toString()}`}
                    download
                    aria-label={t('buckets.download_aria', { key: row.obj.key }, locale)}
                    className="inline-flex h-7 w-7 items-center justify-center rounded-md text-muted transition-gamja-fast hover:bg-soft hover:text-ink"
                  >
                    <Download className="h-3.5 w-3.5" />
                  </DownloadLink>
                )}
                <IconButton
                  icon={Files}
                  label={t('user.copy', undefined, locale)}
                  aria-label={t('buckets.copy_aria', { key: row.obj.key }, locale)}
                  onClick={() => onCopyObject(row.obj)}
                />
                <IconButton
                  icon={Link2}
                  label={t('user.presign', undefined, locale)}
                  aria-label={t('buckets.presign_aria', { key: row.obj.key }, locale)}
                  onClick={() => onPresignObject(row.obj)}
                />
                {row.obj.can_delete && (
                  <IconButton
                    icon={Trash2}
                    label={t('user.delete', undefined, locale)}
                    aria-label={t('buckets.delete_key_aria', { key: row.obj.key }, locale)}
                    onClick={() => onDeleteObject(row.obj)}
                    className="hover:bg-danger-bg hover:text-danger-strong"
                  />
                )}
              </div>
            </TableCell>
          </TableRow>
        ),
      )}
    </>
  );
}
