import * as React from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { uploadCommand, uploadFile, type UploadContext } from '@/lib/api';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Locale, UploadSession } from '@/lib/types';
import {
  resumableUpload,
  SourceMismatchError,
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
  const { toast } = useToast();
  // Admission and cancellation are synchronous, even before React renders.
  // The same owner holds the slot through transfer/discard and reload settlement.
  const activeRef = React.useRef<UploadOperation | null>(null);
  const [display, setDisplay] = React.useState<UploadDisplay | null>(null);
  const request = useLatestRequest();

  async function runExclusive(
    operation: UploadOperation,
    initialDisplay: UploadDisplay,
    action: (reportProgress: ReportProgress) => Promise<void>,
  ) {
    if (activeRef.current || !canDispatch()) return;
    activeRef.current = operation;
    const token = request.begin();
    setDisplay(initialDisplay);
    try {
      await action((ratio, statusText) => {
        if (request.isCurrent(token)) {
          setDisplay({ progress: Math.round(ratio * 100), statusText });
        }
      });
    } finally {
      activeRef.current = null;
      if (request.isCurrent(token)) setDisplay(null);
      // Ignore any delayed progress callbacks after settlement.
      request.invalidate();
    }
  }

  async function performUpload(
    file: File,
    { target, maxBytes = 0, resumable, resumeSession }: StorageUploadRequest,
  ) {
    const controller = new AbortController();
    const objects = target.kind === 'objects';
    const name = { name: file.name };
    const uploading = t('user.upload_uploading', name, locale);
    await runExclusive(
      { kind: 'transfer', controller },
      { progress: 0, statusText: objects ? t('user.upload_preparing', name, locale) : uploading },
      async (reportProgress) => {
        try {
          if (maxBytes > 0 && file.size > maxBytes) {
            toast(
              t(
                objects ? 'user.upload_too_large' : 'files.upload_too_large',
                { ...name, max: byteText(maxBytes) },
                locale,
              ),
              'error',
            );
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
          toast(t('user.upload_done', name, locale), 'success');
          await onReload();
        } catch (err) {
          if (err instanceof DOMException && err.name === 'AbortError') {
            toast(
              t(objects ? 'user.upload_aborted' : 'files.upload_canceled', undefined, locale),
              'warning',
            );
          } else if (err instanceof SourceMismatchError) {
            toast(err.message, 'error');
          } else if (err instanceof UploadPublicationPendingError) {
            toast(err.message, 'warning');
            await onReload();
          } else if (err instanceof UploadSessionError) {
            toast(err.message, 'error');
            await onReload();
          } else {
            toastFailure(toast, t(objects ? 'user.upload_failed' : 'files.upload_failed', name, locale), err);
          }
        }
      },
    );
  }

  async function discardUpload(target: UploadContext, sessionId: string) {
    // A pending session's discard and resume must never overlap.
    await runExclusive({ kind: 'discard' }, { progress: null, statusText: '' }, async () => {
      try {
        await uploadCommand(target, 'abort', { id: sessionId });
        toast(t('user.upload_discarded', undefined, locale), 'success');
        await onReload();
      } catch (err) {
        toastFailure(toast, t('user.upload_discard_failed', undefined, locale), err);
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
