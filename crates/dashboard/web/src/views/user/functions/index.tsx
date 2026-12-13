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
import { DeadLetters } from './DeadLetters';
import { Pager, selectStyle } from './Controls';

const panels = ['Live trace', 'Invocation history', 'Triggers', 'Dead letters'];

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
  const [moving, setMoving] = useState(false);
  const [tab, setTab] = useState(panels[0]);
  const catalog = useResource(({ signal }) => api.list(marker, signal), [], { key: marker });
  const fn = catalog.data?.Functions.find((item) => item.FunctionName === name);
  const choose = <EmptyState title="Select a function above" />;
  return (
    <section className="space-y-4 text-sm text-ink">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold">Functions</h2>
        <ResourceView resource={catalog} subject="Functions">
          {(data) => (
            <>
              <select
                aria-label="Function"
                className={selectStyle}
                disabled={moving}
                value={name}
                onChange={(e) => setName(e.target.value)}
              >
                <option value="">All functions</option>
                {name && !fn && <option value={name}>{name} (unavailable)</option>}
                {data.Functions.map((item) => (
                  <option key={item.FunctionArn}>{item.FunctionName}</option>
                ))}
              </select>
              {!moving && (
                <Pager
                  page={marker}
                  next={data.NextMarker}
                  go={(value) => {
                    setName('');
                    setMarker(value);
                  }}
                />
              )}
              <Button
                disabled={moving}
                loading={catalog.refreshing}
                onClick={() => void catalog.reload()}
              >
                Refresh functions
              </Button>
            </>
          )}
        </ResourceView>
      </div>
      <Tabs value={tab} onValueChange={setTab}>
        <div className="overflow-x-auto">
          <TabsList aria-label="Function tools">
            {panels.map((p) => (
              <TabsTrigger key={p} value={p}>
                {p}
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
          {name && !fn ? (
            choose
          ) : (
            <DeadLetters
              key={name}
              api={api}
              name={name || undefined}
              target={fn ?? catalog.data?.Functions[0]}
              busy={moving}
              setBusy={setMoving}
            />
          )}
        </TabsContent>
      </Tabs>
    </section>
  );
}
