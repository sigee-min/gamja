import { KeyValueRow } from '@/components/shared/KeyValueRow';
import { byteText, number, percent, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { DeviceInfo, TableOverviewView } from '@/lib/types';

export function MicroStoreDetailBody({ device, nodeId }: { device: DeviceInfo; nodeId?: string }) {
  const usedPct = percent(device.committed_bytes, device.capacity_bytes);
  return (
    <div className="rounded-lg border border-line bg-card px-4 py-2">
      {nodeId && <KeyValueRow label={t('detail.node')} value={nodeId} mono />}
      <KeyValueRow label={t('detail.kind')} value={device.kind} mono />
      {device.path && <KeyValueRow label={t('detail.path')} value={device.path} mono />}
      {device.error && <KeyValueRow label={t('detail.probe_error')} value={device.error} />}
      <KeyValueRow label={t('detail.registered_capacity')} value={byteText(device.capacity_bytes)} mono />
      <KeyValueRow label={t('detail.observed_capacity')} value={byteText(device.observed_capacity_bytes)} mono />
      <KeyValueRow
        label={t('detail.committed_range')}
        value={`${byteText(device.committed_bytes)} (${number(usedPct, 1)}%)`}
        mono
      />
      <KeyValueRow label={t('detail.pending_append')} value={byteText(device.pending_bytes)} mono />
      <KeyValueRow
        label={t('detail.sector_size')}
        value={`${device.logical_sector_bytes} / ${device.physical_sector_bytes} B`}
        mono
      />
    </div>
  );
}

export function TableDetailBody({ table }: { table: TableOverviewView }) {
  const pk = `${table.partition_key.name} (${table.partition_key.kind})`;
  const sk = table.sort_key ? ` / ${table.sort_key.name} (${table.sort_key.kind})` : '';
  return (
    <div className="rounded-lg border border-line bg-card px-4 py-2">
      <KeyValueRow label={t('detail.primary_key')} value={`${pk}${sk}`} mono />
      <KeyValueRow
        label={t('detail.items_size')}
        value={`${number(table.metrics.item_count)} / ${byteText(table.metrics.total_bytes)}`}
        mono
      />
      <KeyValueRow
        label={t('detail.read_write_ops')}
        value={`${number(table.metrics.read_ops_total)} / ${number(table.metrics.write_ops_total)}`}
        mono
      />
      <KeyValueRow
        label={t('detail.vector_sparse_payload')}
        value={`${table.vector_indexes.length} / ${table.sparse_indexes.length} / ${table.payload_indexes.length}`}
        mono
      />
      <KeyValueRow
        label={t('detail.multivector_gsi_lsi')}
        value={`${table.multi_vector_indexes.length} / ${table.gsi_count} / ${table.lsi_count}`}
        mono
      />
      <KeyValueRow label={t('detail.cdc_lag')} value={number(table.metrics.cdc_events_pending)} mono />
      <KeyValueRow label={t('detail.created')} value={utcTimestamp(table.created_at_ms)} mono />
    </div>
  );
}
