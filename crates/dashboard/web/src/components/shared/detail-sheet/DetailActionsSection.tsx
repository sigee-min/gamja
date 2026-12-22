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
    return (
      <ActionBox>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => onNodeAction('node_drain', target.agent.node_id)}
         icon={ArrowDownToLine}>
          {t('cluster.drain')}
        </Button>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => onNodeAction('gc_trigger', target.agent.node_id)}
         icon={Recycle}>
          {t('cluster.gc')}
        </Button>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => onNodeAction('scrub', target.agent.node_id)}
         icon={ScanSearch}>
          {t('cluster.scrub')}
        </Button>
        <Button
          variant="secondary"
          size="sm"
          onClick={() =>
            onNodeAction(
              target.agent.node_state === 'cordoned' ? 'node_uncordon' : 'node_cordon',
              target.agent.node_id,
            )
          }
         icon={target.agent.node_state === 'cordoned' ? CircleCheck : Ban}>
          {target.agent.node_state === 'cordoned' ? t('cluster.uncordon') : t('cluster.cordon')}
        </Button>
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
