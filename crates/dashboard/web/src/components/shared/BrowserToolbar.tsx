import * as React from 'react';
import { FolderPlus, RefreshCw, Upload } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

interface BrowserToolbarProps {
  children: React.ReactNode;
  canMkdir: boolean;
  canUpload: boolean;
  loading: boolean;
  uploadBusy: boolean;
  uploadProgress: number | null;
  uploadStatusText: string;
  locale: Locale;
  onOpenMkdir: () => void;
  onUploadFile: (file: File) => Promise<void>;
  onCancelUpload: () => void;
  onRefresh: () => Promise<void>;
}

/** Storage browsers supply their own breadcrumbs and mutation dispatch. */
export function BrowserToolbar({
  children,
  canMkdir,
  canUpload,
  loading,
  uploadBusy,
  uploadProgress,
  uploadStatusText,
  locale,
  onOpenMkdir,
  onUploadFile,
  onCancelUpload,
  onRefresh,
}: BrowserToolbarProps) {
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-sm">{children}</div>
        <div className="flex flex-wrap items-center gap-2">
          {canMkdir && (
            <Button variant="secondary" size="sm" onClick={onOpenMkdir} icon={FolderPlus}>
              {t('user.new_folder', undefined, locale)}
            </Button>
          )}
          {canUpload && (
            <>
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                disabled={uploadBusy}
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (!uploadBusy && file) void onUploadFile(file);
                }}
              />
              <Button
                variant="primary"
                size="sm"
                onClick={() => fileInputRef.current?.click()}
                disabled={uploadBusy}
                icon={Upload}
              >
                {t('user.upload', undefined, locale)}
              </Button>
            </>
          )}
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void onRefresh()}
            disabled={loading}
            icon={RefreshCw}
          >
            {t('nav.refresh', undefined, locale)}
          </Button>
        </div>
      </div>

      {uploadProgress !== null && (
        <Card>
          <CardContent className="space-y-2 p-4">
            <div className="flex items-center justify-between gap-2 text-sm">
              <span className="font-medium text-ink">{uploadStatusText}</span>
              <div className="flex items-center gap-2">
                <span className="tabular-nums text-ink3">{uploadProgress}%</span>
                <Button variant="ghost" size="sm" onClick={onCancelUpload}>
                  {t('op.cancel', undefined, locale)}
                </Button>
              </div>
            </div>
            <progress
              aria-label={t('user.upload', undefined, locale)}
              value={uploadProgress}
              max={100}
              className="h-1.5 w-full overflow-hidden rounded-full bg-line [&::-moz-progress-bar]:bg-ink [&::-webkit-progress-bar]:bg-line [&::-webkit-progress-value]:bg-ink"
            />
          </CardContent>
        </Card>
      )}
    </>
  );
}
