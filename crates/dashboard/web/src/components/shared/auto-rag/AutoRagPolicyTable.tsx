import { Database, Pencil, RotateCcw, Trash2 } from 'lucide-react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number } from '@/lib/format';
import type { Resource } from '@/hooks/useResource';
import { t } from '@/lib/i18n';
import type { AutoRagPolicy, AutoRagStatusReply, Locale } from '@/lib/types';
import { getAutoRagPolicyMode } from './autoRagForm';

export interface AutoRagPolicyTableProps {
  resource: Resource<AutoRagStatusReply[]>;
  items: readonly AutoRagStatusReply[];
  locale: Locale;
  busy: boolean;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
  onEdit: (policy: AutoRagPolicy) => void;
  onReplay: (policyId: string) => void;
  onDelete: (policyId: string) => void;
}

export function AutoRagPolicyTable({
  resource,
  items,
  locale,
  busy,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  onEdit,
  onReplay,
  onDelete,
}: AutoRagPolicyTableProps) {
  const paged = paginateSlice(items, page, pageSize);
  const { data, error, updatedAt, refreshing, reload } = resource;
  const subject = t('autorag.title', undefined, locale);

  return (
    <>
      {data !== undefined && error && (
        <StaleNotice
          error={error}
          subject={subject}
          updatedAt={updatedAt}
          onRetry={() => void reload()}
          retrying={refreshing}
          className="m-3"
        />
      )}
      <Table aria-label={subject}>
        <TableHeader>
          <TableRow>
            <TableHead>{t('autorag.policy_id', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.bucket', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.table', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.mode', undefined, locale)}</TableHead>
            <TableHead>{t('common.status', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.indexed', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.cache_hits', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.dlq', undefined, locale)}</TableHead>
            <TableHead className="text-right">{t('autorag.col_action', undefined, locale)}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableStateRow
              colSpan={9}
              subject={subject}
              loading={data === undefined && refreshing}
              error={data === undefined ? error : null}
              emptyMessage={t('autorag.empty', undefined, locale)}
              onRetry={() => void reload()}
            />
          ) : (
            paged.rows.map((item) => {
              const { policy, stats, dlq_entries } = item;
              const mode = getAutoRagPolicyMode(policy);
              const status = policy.enabled ? 'enabled' : 'disabled';
              const dlqTotal = Math.max(stats.dlq_count, dlq_entries.length);
              return (
                <TableRow key={policy.policy_id}>
                  <TableCell>
                    <div className="font-code text-xs font-semibold text-ink">
                      {policy.policy_id}
                    </div>
                    {policy.prefix_filter && (
                      <div className="font-code text-2xs text-muted">
                        {t('autorag.prefix_value', { prefix: policy.prefix_filter }, locale)}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="font-code text-xs text-ink">
                    {policy.source_bucket}
                  </TableCell>
                  <TableCell>
                    <div className="inline-flex items-center gap-1 font-code text-xs text-ink">
                      <Database className="h-3 w-3 text-muted" />
                      <span>{policy.target_table}</span>
                    </div>
                  </TableCell>
                  <TableCell className="text-xs">
                    {t(`autorag.mode_${mode}`, undefined, locale)}
                  </TableCell>
                  <TableCell>
                    <StatusLabel
                      state={status}
                      label={t(`autorag.value_${status}`, undefined, locale)}
                    />
                  </TableCell>
                  <TableCell className="text-xs tabular-nums">
                    {t(
                      'autorag.indexed_value',
                      { objects: number(stats.indexed_objects), chunks: number(stats.indexed_chunks) },
                      locale,
                    )}
                  </TableCell>
                  <TableCell className="text-xs tabular-nums text-muted">
                    {t('autorag.cached_value', { n: number(stats.skipped_unchanged_chunks) }, locale)}
                  </TableCell>
                  <TableCell>
                    <div className="inline-flex items-center gap-1.5">
                      <StatusLabel
                        state={dlqTotal > 0 ? 'failed' : 'enabled'}
                        label={`${dlqTotal} DLQ`}
                      />
                      {dlqTotal > 0 && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => onReplay(policy.policy_id)}
                          disabled={busy}
                          aria-label={`${t('autorag.replay', undefined, locale)} ${policy.policy_id}`}
                          icon={RotateCcw}
                        >
                          {t('autorag.replay', undefined, locale)}
                        </Button>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="inline-flex items-center justify-end gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => onEdit(policy)}
                        disabled={busy}
                        aria-label={`${t('autorag.edit', undefined, locale)} ${policy.policy_id}`}
                        icon={Pencil}
                      >
                        {t('autorag.edit', undefined, locale)}
                      </Button>
                      <ActionConfirmation
                        action="autorag"
                        params={{
                          id: policy.policy_id,
                          bucket: policy.source_bucket,
                          table: policy.target_table,
                        }}
                        disabled={busy}
                        onConfirm={() => onDelete(policy.policy_id)}
                      >
                        {(ask) => (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-muted hover:text-danger-strong"
                            onClick={ask}
                            disabled={busy}
                            aria-label={`${t('autorag.delete', undefined, locale)} ${policy.policy_id}`}
                            icon={Trash2}
                          >
                            {t('autorag.delete', undefined, locale)}
                          </Button>
                        )}
                      </ActionConfirmation>
                    </div>
                  </TableCell>
                </TableRow>
              );
            })
          )}
        </TableBody>
      </Table>

      <PaginationBar
        total={items.length}
        page={paged.window.page}
        pageSize={pageSize}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        ariaLabel={t('autorag.pagination', undefined, locale)}
      />
    </>
  );
}
