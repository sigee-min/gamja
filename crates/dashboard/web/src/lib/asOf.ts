export type ParsedAsOfMs =
  { kind: 'absent' } | { kind: 'valid'; value: number } | { kind: 'invalid'; message: string };

const AS_OF_INVALID_MESSAGE = 'As-Of must be a positive integer epoch timestamp in milliseconds';

export function parseAsOfMs(raw: string): ParsedAsOfMs {
  const trimmed = raw.trim();
  if (!trimmed) return { kind: 'absent' };
  if (!/^\d+$/.test(trimmed)) {
    return { kind: 'invalid', message: AS_OF_INVALID_MESSAGE };
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value <= 0) {
    return { kind: 'invalid', message: AS_OF_INVALID_MESSAGE };
  }
  return { kind: 'valid', value };
}
