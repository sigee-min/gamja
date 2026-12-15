import type { DataSourceValue } from '@/lib/types/rdb';

export function formatCellValue(cell: DataSourceValue): string {
  switch (cell.type) {
    case 'null':
      return 'NULL';
    case 'bool':
      return cell.value ? 'true' : 'false';
    case 'int':
      return cell.value;
    case 'float':
      return String(cell.value);
    case 'string':
      return cell.value;
    case 'bytes':
      return `\\x${cell.value.map((b) => b.toString(16).padStart(2, '0')).join('')}`;
    case 'array':
      return `[${cell.value.map(formatCellValue).join(', ')}]`;
    case 'json':
      return JSON.stringify(cell.value);
  }
}

export function CellValue({ value }: { value: DataSourceValue }) {
  if (value.type === 'null') {
    return <span className="font-code text-xs italic text-ink-3">NULL</span>;
  }
  if (value.type === 'bool') {
    return <span className="font-code text-xs text-ink">{value.value ? 'true' : 'false'}</span>;
  }
  if (value.type === 'int') {
    return <span className="font-code text-xs tabular-nums text-ink">{value.value}</span>;
  }
  if (value.type === 'float') {
    return <span className="font-code text-xs tabular-nums text-ink">{String(value.value)}</span>;
  }
  return <span className="font-code text-xs text-ink break-all">{formatCellValue(value)}</span>;
}
