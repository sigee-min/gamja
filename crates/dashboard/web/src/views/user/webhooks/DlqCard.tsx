import { RefreshCw } from 'lucide-react';
import { HookDlqTable } from '@/components/shared/HookDlqTable';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import type { HookConfig, HookDlqEntry, Locale } from '@/lib/types';

export interface DlqCardProps {
  dlq: HookDlqEntry[];
  /** Known webhooks, so that a row can say the name. */
  hooks?: HookConfig[];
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
  hooks,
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
      renderWebhook={(id) => {
        const name = hooks?.find((hook) => hook.id === id)?.name;
        return (
          name && (
            <>
              <div className="font-medium">{name}</div>
              <div className="font-code text-xs text-ink3">{id}</div>
            </>
          )
        );
      }}
      labels={{
        title: t('userView.failed_deliveries', undefined, locale),
        replayAll: t('webhooks.replay_all', undefined, locale),
        replayingAll: t('webhooks.replaying_all', undefined, locale),
        replay: t('webhooks.replay', undefined, locale),
        emptyMessage: t('empty.dlq', undefined, locale),
        paginationAriaLabel: t('webhooks.dlq_pagination', undefined, locale),
      }}
    />
  );
}
