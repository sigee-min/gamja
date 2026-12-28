import { StatusLabel } from '@/components/shared/StatusLabel';
import {
  ADMIN_PAGES,
  type AdminPage,
  pageLabel,
  pageSearchValue,
} from '@/components/layout/consoleNav';
import { CommandDialog, CommandEntry, CommandGroup } from '@/components/ui/command';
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
  const runAndClose = (fn: () => void) => () => {
    onOpenChange(false);
    fn();
  };

  return (
    <CommandDialog open={open} onOpenChange={onOpenChange}>
      <CommandGroup heading={t('quick_open.group_pages')}>
        {ADMIN_PAGES.map((page) => (
          <CommandEntry
            key={page.id}
            value={pageSearchValue('admin', page)}
            name={pageLabel(page)}
            hint={page.groupKey && t(page.groupKey)}
            onSelect={runAndClose(() => onSelectNav(page.id))}
          />
        ))}
      </CommandGroup>
      <CommandGroup heading={t('quick_open.group_diagnostics')}>
        <CommandEntry
          value="doctor preflight diagnostics health check"
          name={t('quick_open.doctor')}
          onSelect={runAndClose(onOpenDoctor)}
        />
        <CommandEntry
          value="refresh reload state"
          name={t('quick_open.refresh')}
          onSelect={runAndClose(onRefresh)}
        />
      </CommandGroup>
      {nodes.length > 0 && (
        <CommandGroup heading={t('quick_open.group_nodes')}>
          {nodes.map((agent) => (
            <CommandEntry
              key={agent.node_id}
              value={`node ${agent.node_id} ${agent.rack} ${agent.rpc_addr}`}
              name={agent.node_id}
              code
              hint={<StatusLabel state={agent.node_state} textOnly />}
              onSelect={runAndClose(() => onSelectNode(agent))}
            />
          ))}
        </CommandGroup>
      )}
      {tables.length > 0 && (
        <CommandGroup heading={t('quick_open.group_tables')}>
          {tables.map((table) => (
            <CommandEntry
              key={table.name}
              value={`table ${table.name}`}
              name={table.name}
              code
              hint={t('quick_open.parts', { n: table.partition_count })}
              onSelect={runAndClose(() => onSelectTable(table))}
            />
          ))}
        </CommandGroup>
      )}
    </CommandDialog>
  );
}
