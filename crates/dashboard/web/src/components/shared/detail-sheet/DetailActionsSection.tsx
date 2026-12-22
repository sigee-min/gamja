import { ArrowDownToLine, Ban, CircleCheck, Recycle, ScanSearch, Shrink, Split } from 'lucide-react';
import type * as React from 'react';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import type { TableOverviewView } from '@/lib/types';
import type { DetailNodeAction, DetailTarget } from './detailTypes';

function ActionBox({ children }: { children: React.ReactNode }) {
  return (
    <div className="space-y-2 rounded-lg border border-line bg-card p-3">
      <div className="text-xs font-semibold text-ink3">
        {t('detail.actions')}
      </div>
      <div className="flex flex-wrap gap-2">{children}</div>
    </div>
  );
}

export interface DetailActionsSectionProps {
  target: DetailTarget;
  onNodeAction?: (action: DetailNodeAction, targetId: string) => void;
  onTableAction?: (
    action: 'table_split_partition' | 'table_compact_vectors',
    table: TableOverviewView,
  ) => void;
}

export function DetailActionsSection({
  target,
  onNodeAction,
  onTableAction,
}: DetailActionsSectionProps) {
  if (target.kind === 'node' && onNodeAction) {
    const { node_id: node, node_state: state } = target.agent;
    const cordoned = state === 'cordoned';
    return (
      <ActionBox>
        <Button
          size="sm"
          onClick={() => onNodeAction(cordoned ? 'node_uncordon' : 'node_cordon', node)}
          icon={cordoned ? CircleCheck : Ban}
        >
          {t(cordoned ? 'opsView.uncordon' : 'opsView.cordon')}
        </Button>
        <Button size="sm" onClick={() => onNodeAction('node_drain', node)} icon={ArrowDownToLine}>
          {t('opsView.drain')}
        </Button>
        <Button size="sm" onClick={() => onNodeAction('scrub', node)} icon={ScanSearch}>
          {t('cluster.scrub')}
        </Button>
        <Button size="sm" onClick={() => onNodeAction('gc_trigger', node)} icon={Recycle}>
          {t('cluster.gc')}
        </Button>
        {state === 'draining' && (
          <p className="basis-full text-xs text-ink2">{t('opsView.sheet.draining')}</p>
        )}
      </ActionBox>
    );
  }

  if (target.kind === 'micro_store' && onNodeAction) {
    return (
      <ActionBox>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => onNodeAction('gc_trigger', target.nodeId)}
          icon={Recycle}
        >
          {t('cluster.gc')}
        </Button>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => onNodeAction('scrub', target.nodeId)}
          icon={ScanSearch}
        >
          {t('cluster.scrub')}
        </Button>
      </ActionBox>
    );
  }

  if (target.kind === 'table' && onTableAction) {
    return (
      <ActionBox>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => onTableAction('table_split_partition', target.table)}
         icon={Split}>
          {t('tables.split')}
        </Button>
        {target.table.vector_indexes.length > 0 && (
          <Button
            variant="secondary"
            size="sm"
            onClick={() => onTableAction('table_compact_vectors', target.table)}
           icon={Shrink}>
            {t('tables.compact')}
          </Button>
        )}
      </ActionBox>
    );
  }

  return null;
}
