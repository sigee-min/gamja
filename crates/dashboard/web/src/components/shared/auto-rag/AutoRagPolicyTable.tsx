import { RotateCcw } from 'lucide-react';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { ageText, StaleNotice, TableStateRow } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number, utcTimestamp } from '@/lib/format';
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
            <TableHead>{t('adminDataView.autorag.col_policy', undefined, locale)}</TableHead>
            <TableHead>{t('common.status', undefined, locale)}</TableHead>
            <TableHead>{t('autorag.indexed', undefined, locale)}</TableHead>
            <TableHead>{t('adminDataView.autorag.col_last_run', undefined, locale)}</TableHead>
            <TableHead className="text-right">
              {t('autorag.col_action', undefined, locale)}
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableStateRow
              colSpan={5}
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
              const lastFailure = [...dlq_entries].sort(
                (a, b) => b.failed_at_ms - a.failed_at_ms,
              )[0];
              return (
                <TableRow key={policy.policy_id}>
                  <TableCell>
                    <div className="font-semibold">
                      <Name row>{policy.policy_id}</Name>
                    </div>
                    <div className="mt-1">
                      <Name>
                        {policy.prefix_filter
                          ? `${policy.source_bucket}/${policy.prefix_filter}`
                          : policy.source_bucket}
                      </Name>{' '}
                      <span aria-hidden>→</span>{' '}
                      <Name>{policy.target_table}</Name>
                    </div>
                    <div className="text-xs text-ink3">
                      {t(`autorag.mode_${mode}`, undefined, locale)}
                    </div>
                  </TableCell>
                  <TableCell>
                    {dlqTotal > 0 && (
                      <>
                        <StatusLabel
                          state="failed"
                          label={t('adminDataView.autorag.failed', { n: number(dlqTotal) }, locale)}
                        />
                        {lastFailure ? (
                          <p className="line-clamp-3 max-w-md wrap-anywhere">
                            <Name>{`${lastFailure.object_key}:`}</Name>{' '}
                            {lastFailure.error}
                          </p>
                        ) : (
                          <p className="line-clamp-3 max-w-md wrap-anywhere">{stats.last_error}</p>
                        )}
                        <Button
                          size="sm"
                          className="my-1 whitespace-nowrap"
                          variant="secondary"
                          onClick={() => onReplay(policy.policy_id)}
                          disabled={busy}
                          aria-label={`${t('autorag.replay', undefined, locale)} ${policy.policy_id}`}
                          icon={RotateCcw}
                        >
                          {t('autorag.replay', undefined, locale)}
                        </Button>
                      </>
                    )}
                    <StatusLabel
                      state={status}
                      textOnly={dlqTotal > 0}
                      label={t(`autorag.value_${status}`, undefined, locale)}
                      className={dlqTotal > 0 ? 'block text-xs text-ink3' : undefined}
                    />
                  </TableCell>
                  <TableCell>
                    <div className="tabular-nums">
                      {t(
                        'autorag.indexed_value',
                        {
                          objects: number(stats.indexed_objects),
                          chunks: number(stats.indexed_chunks),
                        },
                        locale,
                      )}
                    </div>
                    <div className="text-xs tabular-nums text-ink3">
                      {t(
                        'adminDataView.autorag.unchanged',
                        { n: number(stats.skipped_unchanged_chunks) },
                        locale,
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="min-w-24">
                    {stats.last_sync_ms ? (
                      <>
                        {ageText(stats.last_sync_ms)}
                        <div className="text-xs text-ink3">{utcTimestamp(stats.last_sync_ms)}</div>
                      </>
                    ) : (
                      t('adminDataView.autorag.never', undefined, locale)
                    )}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="inline-flex items-center justify-end gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => onEdit(policy)}
                        disabled={busy}
                        aria-label={`${t('autorag.edit', undefined, locale)} ${policy.policy_id}`}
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
                            className="text-ink3 hover:text-bad"
                            onClick={ask}
                            disabled={busy}
                            aria-label={`${t('autorag.delete', undefined, locale)} ${policy.policy_id}`}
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
