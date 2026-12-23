import { t } from '@/lib/i18n';
import { useState } from 'react';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { EmptyState, ResourceView } from '@/components/shared/state';
import { useResource } from '@/hooks/useResource';
import type { UserInventoryState } from '@/hooks/useUserInventory';
import { functionClient } from '@/lib/api/functions';
import { LiveTrace } from './LiveTrace';
import { History } from './History';
import { Triggers } from './Triggers';
import { useRedrive } from './useRedrive';
import { DeadLetters } from './DeadLetters';
import { Pager, FunctionSelect } from './Controls';

const panels = [
  'functions.live_trace',
  'functions.history',
  'functions.triggers',
  'functions.letters',
];

export default function FunctionsView({
  csrf,
  buckets,
}: {
  csrf: string;
  buckets: UserInventoryState['buckets'];
}) {
  const api = functionClient(csrf);
  const [marker, setMarker] = useState<string>();
  const [name, setName] = useState('');
  const [tab, setTab] = useState(panels[0]);
  const catalog = useResource(({ signal }) => api.list(marker, signal), [], { key: marker });
  const fn = catalog.data?.Functions.find((item) => item.FunctionName === name);
  const redrive = useRedrive(api, name, fn?.FunctionArn);
  const { busy: moving, progress } = redrive;
  const moved = progress?.moved;
  function select(value: string) {
    redrive.reset();
    setName(value);
  }
  const choose = (
    <EmptyState title={t('functions.choose')} description={t('userView.choose_function_hint')} />
  );
  return (
    <section className="space-y-4 text-sm text-ink">
      <div className="flex flex-wrap items-center gap-2 *:[[role=alert]]:w-full">
        <ResourceView resource={catalog} subject={t('nav.functions')}>
          {(data) => (
            <>
              <FunctionSelect
                label={t('functions.function')}
                disabled={moving}
                value={name}
                onChange={select}
                options={[
                  { value: '', label: t('functions.all') },
                  ...(name && !fn
                    ? [{ value: name, label: t('functions.unavailable', { name }) }]
                    : []),
                  ...data.Functions.map(({ FunctionName: value }) => ({ value, label: value })),
                ]}
              />
              <Button
                disabled={moving}
                loading={catalog.refreshing}
                onClick={() => void catalog.reload()}
              >
                {t('functions.refresh')}
              </Button>
            </>
          )}
        </ResourceView>
        {!moving && (
          <Pager
            page={marker}
            next={catalog.data?.NextMarker}
            go={(value) => {
              select('');
              setMarker(value);
            }}
          />
        )}
      </div>
      <Tabs value={tab} onValueChange={setTab}>
        <div className="overflow-x-auto">
          <TabsList aria-label={t('functions.tools')}>
            {panels.map((p) => (
              <TabsTrigger key={p} value={p}>
                {t(p)}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
        {/* Keep the subscription active while a schedule is created or a move runs. */}
        <TabsContent forceMount hidden={tab !== panels[0]} value={panels[0]}>
          <LiveTrace key={name} api={api} name={name} />
        </TabsContent>
        <TabsContent value={panels[1]}>
          {fn ? <History key={fn.FunctionArn} api={api} name={fn.FunctionName} /> : choose}
        </TabsContent>
        <TabsContent value={panels[2]}>
          {fn ? <Triggers key={fn.FunctionArn} api={api} fn={fn} buckets={buckets} /> : choose}
        </TabsContent>
        <TabsContent forceMount={moving || undefined} hidden={tab !== panels[3]} value={panels[3]}>
          {moved !== undefined && (
            <p role="status" className="mb-3">
              {t(
                moving
                  ? moved === 1
                    ? 'functions.moving_one'
                    : 'functions.moving_many'
                  : moved === 1
                    ? 'functions.moved_one'
                    : 'functions.moved_many',
                { count: moved },
              )}
            </p>
          )}
          {progress?.warning && <p role="alert" className="mb-3 rounded-md bg-warn-soft px-3 py-2 font-semibold text-warn">{t(progress.warning)}</p>}
          {name && !fn ? (
            choose
          ) : (
            <DeadLetters key={name} api={api} name={name || undefined} redrive={redrive} />
          )}
        </TabsContent>
      </Tabs>
    </section>
  );
}
