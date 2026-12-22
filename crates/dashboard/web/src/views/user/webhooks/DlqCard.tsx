import { RefreshCw } from 'lucide-react';
import { HookDlqTable } from '@/components/shared/HookDlqTable';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import type { HookDlqEntry, Locale } from '@/lib/types';

export interface DlqCardProps {
  dlq: HookDlqEntry[];
  busyDlqId: string | null;
  replayingAll: boolean;
  refreshing?: boolean;
  locale?: Locale;
  onRefresh?: () => void;
  onReplayOne: (entryId: string) => void;
  onReplayAll: () => void;
}

export function DlqCard({
  dlq,
  busyDlqId,
  replayingAll,
  refreshing,
  locale,
  onRefresh,
  onReplayOne,
  onReplayAll,
}: DlqCardProps) {
  return (
    <HookDlqTable
      entries={dlq}
      busyEntryId={busyDlqId}
      replayingAll={replayingAll}
      onReplayOne={onReplayOne}
      onReplayAll={onReplayAll}
      headerActions={
        onRefresh ? (
          <Button
            variant="secondary"
            size="sm"
            onClick={onRefresh}
            disabled={refreshing}
            icon={RefreshCw}
          >
            {t('nav.refresh', undefined, locale)}
          </Button>
        ) : undefined
      }
      labels={{
        title: t('webhooks.dlq_title', undefined, locale),
        replayAll: t('webhooks.replay_all', undefined, locale),
        replayingAll: t('webhooks.replaying_all', undefined, locale),
        replay: t('webhooks.replay', undefined, locale),
        emptyMessage: t('empty.dlq', undefined, locale),
        paginationAriaLabel: t('webhooks.dlq_pagination', undefined, locale),
      }}
    />
  );
}
