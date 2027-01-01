import { Check, Plus, RefreshCw } from 'lucide-react';
import { Pager } from '@/components/shared/CursorPager';
import * as React from 'react';
import { PageTabs } from '@/components/layout/PageTabs';
import { FormField } from '@/components/shared/FormField';
import { HookCreateSheet, type HookFields } from '@/components/shared/HookCreateSheet';
import { HookDlqTable } from '@/components/shared/HookDlqTable';
import { ResourceView } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { TabsContent } from '@/components/ui/tabs';
import { t } from '@/lib/i18n';
import type { HookPreset, Locale } from '@/lib/types';
import { TableCard } from './webhooks/TableCard';
import { useUserWebhooks } from './webhooks/useUserWebhooks';

const PRESET_EVENTS = ['object.created', 'object.deleted', 'table.item.*', 'registry.image.pushed'];

function NewHookFields({ draft, patch, input, locale }: HookFields & { locale: Locale }) {
  const tokens = draft.eventFilter.split(',').map((s) => s.trim()).filter(Boolean);
  return (
    <>
      {input('webhooks.field_id', 'id', { required: true, placeholder: 'rag-ingest-hook', className: 'font-code' })}
      {input('webhooks.field_name', 'name', { required: true, placeholder: 'RAG Pipeline Trigger' })}
      <FormField label={t('webhooks.field_preset', undefined, locale)}>
        {(control) => (
          <Select value={draft.preset} onValueChange={(v) => patch({ preset: v as HookPreset })}>
            <SelectTrigger {...control}><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="webhook">{t('webhooks.preset_webhook', undefined, locale)}</SelectItem>
              <SelectItem value="slack">Slack</SelectItem>
              <SelectItem value="discord">Discord</SelectItem>
            </SelectContent>
          </Select>
        )}
      </FormField>
      {input('webhooks.field_url', 'url', { type: 'url', required: true, placeholder: 'https://hooks.example.com/events', className: 'font-code' })}
      <fieldset>
        <legend className="sr-only">{t('webhooks.field_filter', undefined, locale)}</legend>
        <FormField label={t('webhooks.field_filter', undefined, locale)}>
          {({ id }) => (
            <>
              <div className="flex flex-wrap gap-2">
                {PRESET_EVENTS.map((name) => {
                  const on = tokens.includes(name);
                  return (
                    <Button
                      key={name}
                      size="sm"
                      icon={on ? Check : Plus}
                      aria-pressed={on}
                      onClick={() => patch({ eventFilter: (on ? tokens.filter((i) => i !== name) : [...tokens, name]).join(', ') })}
                      className={on ? 'font-code border-accent bg-accent-soft' : 'font-code'}
                    >
                      {name}
                    </Button>
                  );
                })}
              </div>
              <Input id={id} value={draft.eventFilter} onChange={(e) => patch({ eventFilter: e.target.value })} placeholder="object.created, table.item.*" className="font-code text-sm" />
            </>
          )}
        </FormField>
      </fieldset>
      <div className="grid gap-3 sm:grid-cols-2">
        {input('webhooks.field_dedup', 'dedupSecs', { type: 'number', min: 0, max: 86400, className: 'font-code tabular-nums' })}
        <FormField label={t('webhooks.enabled', undefined, locale)} className="flex items-end justify-between space-y-0 rounded-lg border border-line px-3 py-2">
          {(control) => <Switch {...control} checked={draft.enabled} onCheckedChange={(enabled) => patch({ enabled })} />}
        </FormField>
      </div>
      {input('webhooks.field_secret', 'secret', { type: 'password', autoComplete: 'new-password', placeholder: t('webhooks.secret_ph', undefined, locale) })}
    </>
  );
}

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
    busyDlqId,
    replayingAll,
    loadAll,
    saveHook,
    rowActions,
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
          rowActions={rowActions}
          locale={locale}
          onAddClick={() => setSheetOpen(true)}
          onRefresh={() => void loadAll()}
        />
      </TabsContent>

      <TabsContent value="dlq" className="space-y-4">
        <Pager page={cursor} next={dlqResource.data?.next_cursor ?? undefined} go={setCursor} />
        <ResourceView
          resource={dlqResource}
          subject={t('userView.failed_deliveries', undefined, locale)}
        >
          {({ entries }) => (
            <HookDlqTable
              entries={entries}
              busyEntryId={busyDlqId}
              replayingAll={replayingAll}
              onReplayOne={(id) => void replayOne(id)}
              onReplayAll={() => void replayAll()}
              headerActions={
                <Button
                  size="sm"
                  onClick={() => void dlqResource.reload()}
                  disabled={dlqResource.refreshing}
                  icon={RefreshCw}
                >
                  {t('nav.refresh', undefined, locale)}
                </Button>
              }
              renderWebhook={(id) => {
                const name = hooksResource.data?.find((hook) => hook.id === id)?.name;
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
          )}
        </ResourceView>
      </TabsContent>

      <HookCreateSheet
        open={sheetOpen}
        onOpenChange={setSheetOpen}
        onSubmit={saveHook}
        defaults={{ severity: 'info', eventFilter: 'object.created, object.deleted', dedupSecs: '30' }}
        textKeys={{ title: 'webhooks.add_title', description: 'webhooks.add_desc', submit: 'webhooks.save' }}
        locale={locale}
      >
        {(fields) => <NewHookFields {...fields} locale={locale} />}
      </HookCreateSheet>
    </PageTabs>
  );
}
