import * as React from 'react';
import { useNotifications } from '@/components/shared/notifications';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { uploadCommand, uploadFile, type UploadContext } from '@/lib/api';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, UploadSession } from '@/lib/types';
import {
  resumableUpload,
  UploadPublicationPendingError,
  UploadSessionError,
} from '@/lib/upload';

const RESUMABLE_THRESHOLD_BYTES = 8 * 1024 * 1024;

interface StorageUploadParams {
  canDispatch: () => boolean;
  onReload: () => Promise<void>;
  locale?: Locale;
}

interface StorageUploadRequest {
  target: UploadContext;
  maxBytes?: number;
  resumable?: boolean;
  resumeSession?: UploadSession;
}

type UploadOperation = { kind: 'transfer'; controller: AbortController } | { kind: 'discard' };

interface UploadDisplay {
  progress: number | null;
  statusText: string;
}

type ReportProgress = (ratio: number, statusText: string) => void;

export function useStorageUpload({ canDispatch, onReload, locale }: StorageUploadParams) {
  const { notify, done, failed } = useNotifications();
  // Admission and cancellation are synchronous, even before React renders.
  // The same owner holds the slot through transfer/discard and reload settlement.
  const activeRef = React.useRef<UploadOperation | null>(null);
  const [display, setDisplay] = React.useState<UploadDisplay | null>(null);
  const { run: runUpload } = useAsyncAction();

  async function runExclusive(
    operation: UploadOperation,
    initialDisplay: UploadDisplay,
    action: (reportProgress: ReportProgress) => Promise<void>,
  ) {
    if (activeRef.current || !canDispatch()) return;
    activeRef.current = operation;
    setDisplay(initialDisplay);
    await runUpload(async (signal) => {
      let settled = false;
      try {
        await action((ratio, statusText) => {
          if (!settled && !signal.aborted) {
            setDisplay({ progress: Math.round(ratio * 100), statusText });
          }
        });
      } finally {
        // Ignore any delayed progress callbacks after settlement.
        settled = true;
        activeRef.current = null;
        if (!signal.aborted) setDisplay(null);
      }
    });
  }

  async function performUpload(
    file: File,
    { target, maxBytes = 0, resumable, resumeSession }: StorageUploadRequest,
  ) {
    const controller = new AbortController();
    const objects = target.kind === 'objects';
    const name = { name: file.name };
    const operation = { action: t('user.upload', undefined, locale), target: file.name };
    const uploading = t('user.upload_uploading', name, locale);
    await runExclusive(
      { kind: 'transfer', controller },
      { progress: 0, statusText: objects ? t('user.upload_preparing', name, locale) : uploading },
      async (reportProgress) => {
        try {
          if (maxBytes > 0 && file.size > maxBytes) {
            failed(operation, null, {
              note: t('user.upload_too_large', { max: byteText(maxBytes) }, locale),
            });
            return;
          }
          if (resumeSession || (resumable && file.size > RESUMABLE_THRESHOLD_BYTES)) {
            await resumableUpload(target, file, {
              session: resumeSession,
              signal: controller.signal,
              onProgress: reportProgress,
            });
          } else {
            await uploadFile(target.share, target.path, file, target.csrf, {
              kind: target.kind,
              signal: controller.signal,
              onProgress: (ratio) => reportProgress(ratio, uploading),
            });
          }
          done(operation);
          await onReload();
        } catch (err) {
          if (err instanceof UploadPublicationPendingError) {
            notify({
              tone: 'warning',
              title: t('user.upload_pending', undefined, locale),
              target: file.name,
              detail: err.message,
            });
            await onReload();
            return;
          }
          // Cancelling is no event; a part that can be resumed stays in the list of the page.
          failed(operation, err);
          if (err instanceof UploadSessionError) await onReload();
        }
      },
    );
  }

  async function discardUpload(target: UploadContext, sessionId: string) {
    // A pending session's discard and resume must never overlap.
    const operation = { action: t('user.upload_discard', undefined, locale), target: sessionId };
    await runExclusive({ kind: 'discard' }, { progress: null, statusText: '' }, async () => {
      try {
        await uploadCommand(target, 'abort', { id: sessionId });
        done(operation);
        await onReload();
      } catch (err) {
        failed(operation, err);
      }
    });
  }

  function cancelUpload() {
    const operation = activeRef.current;
    if (operation?.kind === 'transfer') operation.controller.abort();
  }

  return {
    uploadBusy: display !== null,
    uploadProgress: display?.progress ?? null,
    uploadStatusText: display?.statusText ?? '',
    performUpload,
    discardUpload,
    cancelUpload,
  };
}
