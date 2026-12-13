import { RowActions } from '@/components/shared/RowActions';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import * as React from 'react';
import { FileJson, Play, Plus, Trash2 } from 'lucide-react';
import { CursorPaginationBar, cursorEmptyMessage } from '@/components/shared/PaginationBar';
import type { CursorNavigation } from '@/hooks/useCursorPage';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { ValidatedBranchOptions } from '@/hooks/useBranchRequestScope';
import type {
  Locale,
  TableItemRecord,
  TableItemsQueryRequest,
  TableOverviewView,
} from '@/lib/types';
import { extractNonKeyAttributes, TableItemDialogs } from './TableItemDialogs';
import { exampleTableKeys, formatTableItemKey } from './tableUtils';

export const INITIAL_TABLE_ITEMS_QUERY: TableItemsQueryRequest = { mode: 'scan', limit: 100 };

export function buildTableItemsQuery(
  mode: TableItemsQueryRequest['mode'],
  pkInput: string,
  skInput: string,
  hasSortKey: boolean,
): TableItemsQueryRequest {
  const pk = mode === 'scan' ? '' : pkInput.trim();
  const sk = mode === 'scan' || !hasSortKey ? '' : skInput.trim();
  return {
    ...INITIAL_TABLE_ITEMS_QUERY,
    mode,
    ...(pk ? { pk } : {}),
    ...(sk ? { sk } : {}),
  };
}

export interface TableItemsPanelProps {
  activeTable: TableOverviewView;
  csrfToken: string;
  locale: Locale;
  branchRequestOptions: ValidatedBranchOptions;
  items: TableItemRecord[];
  itemsLoading: boolean;
  itemsError: Error | null;
  itemsUpdatedAt: number | null;
  submittedQuery: TableItemsQueryRequest;
  itemNavigation: CursorNavigation;
  onRunQuery: (query: TableItemsQueryRequest) => void;
  onRefresh: () => Promise<void>;
  onItemsMutated: () => Promise<void>;
}

export function TableItemsPanel({
  activeTable,
  csrfToken,
  locale,
  branchRequestOptions,
  items,
  itemsLoading,
  itemsError,
  itemsUpdatedAt,
  submittedQuery,
  itemNavigation,
  onRunQuery,
  onRefresh,
  onItemsMutated,
}: TableItemsPanelProps) {
  const [syncedQuery, setSyncedQuery] = React.useState(submittedQuery);
  const [itemMode, setItemMode] = React.useState<TableItemsQueryRequest['mode']>(
    submittedQuery.mode,
  );
  const [queryPk, setQueryPk] = React.useState(submittedQuery.pk ?? '');
  const [querySk, setQuerySk] = React.useState(submittedQuery.sk ?? '');

  if (syncedQuery !== submittedQuery) {
    setSyncedQuery(submittedQuery);
    setItemMode(submittedQuery.mode);
    setQueryPk(submittedQuery.pk ?? '');
    setQuerySk(submittedQuery.sk ?? '');
  }

  const [itemEditorOpen, setItemEditorOpen] = React.useState(false);
  const [itemEditorMode, setItemEditorMode] = React.useState<'put' | 'update'>('put');
  const [editingItem, setEditingItem] = React.useState<TableItemRecord | null>(null);
  const [itemJson, setItemJson] = React.useState('');
  const [deleteItemTarget, setDeleteItemTarget] = React.useState<TableItemRecord | null>(null);

  const handleRunQuery = () => {
    if (itemsLoading || branchRequestOptions === null) return;
    const query = buildTableItemsQuery(
      itemMode,
      queryPk,
      querySk,
      Boolean(activeTable.sort_key),
    );
    setItemMode(query.mode);
    setQueryPk(query.pk ?? '');
    setQuerySk(query.sk ?? '');
    onRunQuery(query);
  };

  return (
    <>
      {items.length > 0 && itemsError && (
        <StaleNotice
          error={itemsError}
          subject={t('tables.tab_items', undefined, locale)}
          updatedAt={itemsUpdatedAt}
          onRetry={() => void onRefresh()}
          retrying={itemsLoading}
        />
      )}

      <Card className="overflow-hidden">
        <CardHeader className="flex-wrap">
          <CardTitle>{t('tables.items_explorer', undefined, locale)}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={itemMode}
              onValueChange={(v) => setItemMode(v as TableItemsQueryRequest['mode'])}
            >
              <SelectTrigger
                size="sm"
                className="w-[110px]"
                aria-label={t('tables.item_mode_aria', undefined, locale)}
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="scan">Scan</SelectItem>
                <SelectItem value="query">Query</SelectItem>
                <SelectItem value="get">GetItem</SelectItem>
              </SelectContent>
            </Select>
            {itemMode !== 'scan' && (
              <>
                <Input
                  value={queryPk}
                  onChange={(e) => setQueryPk(e.target.value)}
                  placeholder={t(
                    'tables.pk_value',
                    { name: activeTable.partition_key.name },
                    locale,
                  )}
                  className="w-36 font-code text-xs"
                />
                {activeTable.sort_key && (
                  <Input
                    value={querySk}
                    onChange={(e) => setQuerySk(e.target.value)}
                    placeholder={t(
                      'tables.sk_optional',
                      { name: activeTable.sort_key.name },
                      locale,
                    )}
                    className="w-36 font-code text-xs"
                  />
                )}
              </>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={handleRunQuery}
              disabled={itemsLoading || branchRequestOptions === null}
              icon={Play}
            >
              {t('tables.run', undefined, locale)}
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setItemEditorMode('put');
                setEditingItem(null);
                const seed = Object.fromEntries(
                  exampleTableKeys(activeTable).map(({ name, kind, value }) => [name, { [kind]: String(value) }]),
                );
                setItemJson(JSON.stringify(seed, null, 2));
                setItemEditorOpen(true);
              }}
              disabled={branchRequestOptions === null}
              icon={Plus}
            >
              PutItem
            </Button>
          </div>
        </CardHeader>

        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('tables.col_key', undefined, locale)}</TableHead>
              <TableHead>{t('tables.col_payload_json', undefined, locale)}</TableHead>
              <TableHead className="text-right">{t('detail.actions', undefined, locale)}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.length === 0 ? (
              <TableStateRow
                colSpan={3}
                subject={t('tables.tab_items', undefined, locale)}
                emptyMessage={cursorEmptyMessage(
                  itemNavigation,
                  t('empty.items', undefined, locale),
                  locale,
                )}
                loading={itemsLoading}
                error={items.length === 0 ? itemsError : null}
                onRetry={() => void onRefresh()}
              />
            ) : (
              items.map((item, idx) => {
                const keyLabel = formatTableItemKey(item, activeTable);
                return (
                  <TableRow key={idx}>
                    <TableCell className="whitespace-pre-wrap font-code text-xs font-medium">
                      {keyLabel}
                    </TableCell>
                    <TableCell className="max-w-lg truncate font-code text-xs text-muted">
                      {JSON.stringify(item)}
                    </TableCell>
                    <TableCell className="text-right">
                      <RowActions
                        rowLabel={keyLabel}
                        inline={[
                          {
                            label: t('op.edit', undefined, locale),
                            ariaLabel: t('tables.edit_item_aria', undefined, locale),
                            icon: FileJson,
                            onClick: () => {
                              setItemEditorMode('update');
                              setEditingItem(item);
                              setItemJson(
                                JSON.stringify(extractNonKeyAttributes(item, activeTable), null, 2),
                              );
                              setItemEditorOpen(true);
                            },
                          },
                          {
                            label: t('user.delete', undefined, locale),
                            ariaLabel: t('tables.delete_item_title', undefined, locale),
                            icon: Trash2,
                            danger: true,
                            onClick: () => setDeleteItemTarget(item),
                          },
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>

        <CursorPaginationBar
          navigation={itemNavigation}
          locale={locale}
          ariaLabel={t('tables.items_pagination', undefined, locale)}
        />
      </Card>

      <TableItemDialogs
        activeTable={activeTable}
        csrfToken={csrfToken}
        locale={locale}
        branchRequestOptions={branchRequestOptions}
        editorOpen={itemEditorOpen}
        onEditorOpenChange={setItemEditorOpen}
        editorMode={itemEditorMode}
        editingItem={editingItem}
        itemJson={itemJson}
        onItemJsonChange={setItemJson}
        deleteTarget={deleteItemTarget}
        onDeleteTargetChange={setDeleteItemTarget}
        onRunQuery={onItemsMutated}
      />
    </>
  );
}
