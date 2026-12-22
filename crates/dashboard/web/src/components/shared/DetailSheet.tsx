import { Bot, Cpu, HardDrive, Layers } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { Button } from '@/components/ui/button';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import { DetailActionsSection } from './detail-sheet/DetailActionsSection';
import {
  buildPilotContext,
  formatDeviceLabel,
  type DetailNodeAction,
  type DetailSheetProps,
  type DetailTarget,
} from './detail-sheet/detailTypes';
import { NodeDetailBody } from './detail-sheet/NodeDetailBody';
import { MicroStoreDetailBody, TableDetailBody } from './detail-sheet/ResourceDetailBodies';

export type { DetailNodeAction, DetailTarget };

export function DetailSheet({
  target,
  open,
  onOpenChange,
  onNodeAction,
  onTableAction,
  onAskPilot,
}: DetailSheetProps) {
  if (!target) {
    return (
      <Sheet open={open} onOpenChange={onOpenChange}>
        <SheetContent side="right" size="master-detail">
          <SheetHeader>
            <SheetTitle>{t('detail.select_item')}</SheetTitle>
          </SheetHeader>
        </SheetContent>
      </Sheet>
    );
  }

  const pilotContext = buildPilotContext(target);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" size="master-detail">
        <SheetHeader>
          <div className="flex items-center gap-2">
            {target.kind === 'node' && <Cpu className="h-4 w-4 text-ink3" />}
            {target.kind === 'micro_store' && <HardDrive className="h-4 w-4 text-ink3" />}
            {target.kind === 'table' && <Layers className="h-4 w-4 text-ink3" />}
            <SheetTitle>
              {target.kind === 'node'
                ? target.agent.node_id
                : target.kind === 'micro_store'
                  ? formatDeviceLabel(target.device.id)
                  : target.table.name}
            </SheetTitle>
          </div>
          <SheetDescription className="flex items-center gap-2 font-code">
            {target.kind === 'node' && (
              <>
                <StatusLabel state={target.agent.node_state} />
                <span>{target.agent.rpc_addr}</span>
              </>
            )}
            {target.kind === 'micro_store' && (
              <>
                <StatusLabel state={target.device.state} />
                <span>{target.device.uuid}</span>
              </>
            )}
            {target.kind === 'table' && (
              <span>
                {t('detail.table_summary', {
                  id: number(target.table.table_id),
                  partitions: number(target.table.partition_count),
                  epoch: number(target.table.directory_epoch),
                })}
              </span>
            )}
          </SheetDescription>
        </SheetHeader>

        <SheetBody className="space-y-4">
          {target.kind === 'node' && <NodeDetailBody agent={target.agent} />}
          {target.kind === 'micro_store' && (
            <MicroStoreDetailBody device={target.device} nodeId={target.nodeId} />
          )}
          {target.kind === 'table' && <TableDetailBody table={target.table} />}

          <DetailActionsSection
            target={target}
            onNodeAction={onNodeAction}
            onTableAction={onTableAction}
          />
        </SheetBody>

        <SheetFooter className="justify-between">
          <Button variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            {t('op.cancel')}
          </Button>
          {onAskPilot && (
            <Button variant="primary" size="sm" onClick={() => onAskPilot(pilotContext)} icon={Bot}>
              {t('detail.ask_pilot')}
            </Button>
          )}
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
