import { Cpu, Layers, RefreshCw, Stethoscope } from 'lucide-react';
import * as React from 'react';
import {
  ADMIN_PAGES,
  type AdminPage,
  pageLabel,
  pageSearchValue,
} from '@/components/layout/consoleNav';
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command';
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog';
import { t } from '@/lib/i18n';
import type { AgentCardView, TableOverviewView } from '@/lib/types';

export interface AdminQuickOpenDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  nodes: AgentCardView[];
  tables: TableOverviewView[];
  onSelectNav: (page: AdminPage) => void;
  onSelectNode: (agent: AgentCardView) => void;
  onSelectTable: (table: TableOverviewView) => void;
  onOpenDoctor: () => void;
  onRefresh: () => void;
}

export function AdminQuickOpenDialog({
  open,
  onOpenChange,
  nodes,
  tables,
  onSelectNav,
  onSelectNode,
  onSelectTable,
  onOpenDoctor,
  onRefresh,
}: AdminQuickOpenDialogProps) {
  const runAndClose = React.useCallback(
    (fn: () => void) => {
      onOpenChange(false);
      fn();
    },
    [onOpenChange],
  );

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg overflow-hidden p-0 [&>button]:hidden">
        <DialogTitle className="sr-only">{t('quick_open.title')}</DialogTitle>
        <Command className="border-0">
          <CommandInput placeholder={t('quick_open.placeholder')} />
          <CommandList>
            <CommandEmpty>{t('quick_open.empty')}</CommandEmpty>

            <CommandGroup heading={t('quick_open.group_admin_views')}>
              {ADMIN_PAGES.map((page) => {
                const Icon = page.icon;
                return (
                  <CommandItem
                    key={`admin-${page.id}`}
                    value={pageSearchValue('admin', page)}
                    onSelect={() => runAndClose(() => onSelectNav(page.id))}
                  >
                    <span className="flex items-center gap-2">
                      <Icon className="h-3.5 w-3.5 text-ink3" />
                      <span>{pageLabel(page)}</span>
                    </span>
                    <span className="font-code text-xs text-ink3">{t('space.admin_short')}</span>
                  </CommandItem>
                );
              })}
            </CommandGroup>

            <CommandSeparator />
            <CommandGroup heading={t('quick_open.group_diagnostics')}>
              <CommandItem
                value="doctor preflight diagnostics health check"
                onSelect={() => runAndClose(onOpenDoctor)}
              >
                <span className="flex items-center gap-2">
                  <Stethoscope className="h-3.5 w-3.5 text-ink3" />
                  <span>{t('quick_open.doctor')}</span>
                </span>
                <span className="font-code text-xs text-ink3">{t('quick_open.tag_ops')}</span>
              </CommandItem>
              <CommandItem value="refresh reload state" onSelect={() => runAndClose(onRefresh)}>
                <span className="flex items-center gap-2">
                  <RefreshCw className="h-3.5 w-3.5 text-ink3" />
                  <span>{t('quick_open.refresh')}</span>
                </span>
                <span className="font-code text-xs text-ink3">{t('quick_open.tag_action')}</span>
              </CommandItem>
            </CommandGroup>

            {nodes.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_nodes')}>
                  {nodes.map((agent) => (
                    <CommandItem
                      key={agent.node_id}
                      value={`node ${agent.node_id} ${agent.rack} ${agent.rpc_addr}`}
                      onSelect={() => runAndClose(() => onSelectNode(agent))}
                    >
                      <span className="flex items-center gap-2">
                        <Cpu className="h-3.5 w-3.5 text-ink3" />
                        <span className="font-code">{agent.node_id}</span>
                      </span>
                      <span className="font-code text-xs text-ink3">{agent.node_state}</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {tables.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_tables')}>
                  {tables.map((table) => (
                    <CommandItem
                      key={table.name}
                      value={`table ${table.name}`}
                      onSelect={() => runAndClose(() => onSelectTable(table))}
                    >
                      <span className="flex items-center gap-2">
                        <Layers className="h-3.5 w-3.5 text-ink3" />
                        <span className="font-code">{table.name}</span>
                      </span>
                      <span className="tabular-nums text-xs text-ink3">
                        {t('quick_open.parts', { n: table.partition_count })}
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}
          </CommandList>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
