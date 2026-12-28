import { Pager } from '@/components/shared/CursorPager';
import { HookCreateSheet } from '@/components/shared/HookCreateSheet';
import * as React from 'react';
import { PageTabs } from '@/components/layout/PageTabs';
import { ResourceView } from '@/components/shared/state';
import { TabsContent } from '@/components/ui/tabs';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { DlqCard } from './webhooks/DlqCard';
import { TableCard } from './webhooks/TableCard';
import { useUserWebhooks } from './webhooks/useUserWebhooks';

export interface UserWebhooksViewProps {
  csrfToken: string;
  locale: Locale;
}

export function UserWebhooksView({ csrfToken, locale }: UserWebhooksViewProps) {
  const [tab, setTab] = React.useState<'hooks' | 'dlq'>('hooks');
  const [sheetOpen, setSheetOpen] = React.useState(false);

  const {
    hooksResource,
    dlqResource,
    cursor,
    setCursor,
    busyHookId,
    busyDlqId,
    replayingAll,
    saving,
    loadAll,
    saveHook,
    toggleHook,
    testHook,
    deleteHook,
    replayOne,
    replayAll,
  } = useUserWebhooks(csrfToken);

  return (
    <PageTabs
      value={tab}
      onValueChange={setTab}
      label={t('webhooks.sections', undefined, locale)}
      tabs={[
        { value: 'hooks', label: t('webhooks.tab_hooks', undefined, locale) },
        { value: 'dlq', label: t('userView.failed_deliveries', undefined, locale) },
      ]}
    >
      <TabsContent value="hooks" className="space-y-4">
        <TableCard
          hooks={hooksResource}
          busyHookId={busyHookId}
          locale={locale}
          onAddClick={() => setSheetOpen(true)}
          onRefresh={() => void loadAll()}
          onToggle={(h, checked) => void toggleHook(h, checked)}
          onTest={(h) => void testHook(h)}
          onDelete={(h) => void deleteHook(h)}
        />
      </TabsContent>

      <TabsContent value="dlq" className="space-y-4">
        <Pager page={cursor} next={dlqResource.data?.next_cursor ?? undefined} go={setCursor} />
        <ResourceView
          resource={dlqResource}
          subject={t('userView.failed_deliveries', undefined, locale)}
        >
          {({ entries }) => (
            <DlqCard
              dlq={entries}
              hooks={hooksResource.data ?? []}
              busyDlqId={busyDlqId}
              replayingAll={replayingAll}
              refreshing={dlqResource.refreshing}
              locale={locale}
              onRefresh={() => void dlqResource.reload()}
              onReplayOne={(id) => void replayOne(id)}
              onReplayAll={() => void replayAll()}
            />
          )}
        </ResourceView>
      </TabsContent>

      <HookCreateSheet
        surface="user"
        open={sheetOpen}
        onOpenChange={setSheetOpen}
        saving={saving}
        locale={locale}
        onSubmit={saveHook}
      />
    </PageTabs>
  );
}
