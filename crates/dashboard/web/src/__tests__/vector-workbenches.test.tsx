import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { RagPlayground } from '@/components/shared/auto-rag/RagPlayground';
import { VectorWorkbench } from '@/components/admin/VectorWorkbench';
import { tableCommand } from '@/components/shared/dataCommands';
import { NotificationProvider } from '@/components/shared/notifications';
import {
  buildPayloadFilter, clampTopK, formatAttrSummary, formatItemPreview, hybridSearchBody,
  parseFusionStrategy, parseMultiVectorInput, parseVectorInput, readNumberAttr, readStringAttr,
  type PayloadOpKind,
} from '@/components/shared/vectorQuery';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { setLocale } from '@/lib/i18n';
import type { HybridScoredItem, HybridSearchResponse, TableOverviewView } from '@/lib/types';
import { SAMPLE_TABLE } from './fixtures';
import wire from './rust_wire_contracts.json';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    hybridSearchTable: vi.fn(),
    hybridSearchUserTable: vi.fn(),
    getUserTables: vi.fn(),
    multiVecSearchTable: vi.fn(),
  };
});

function wrap(ui: React.ReactNode) {
  return render(
    <TooltipProvider>
      <NotificationProvider>{ui}</NotificationProvider>
    </TooltipProvider>,
  );
}

it.each(['bound', 'dense only', 'explicit', 'sparse'])('tenant retrieval with %s input', async (mode) => {
  const bound = mode === 'bound' || mode === 'dense only';
  const dense = SAMPLE_TABLE.vector_indexes[0];
  const embedding = bound ? { provider_id: 'offline', generation: 2 } : undefined;
  const sparse_indexes = mode === 'dense only' ? [] : SAMPLE_TABLE.sparse_indexes;
  const table = { ...SAMPLE_TABLE, sparse_indexes, vector_indexes: [{ ...dense, embedding }] };
  vi.mocked(api.getUserTables).mockResolvedValue({ tables: [table] });
  const search = vi.mocked(api.hybridSearchUserTable).mockResolvedValue({
    table: table.name, table_id: 1, plan: null, items: [],
    embedding: embedding && { ...embedding, cached: true },
  });
  wrap(<RagPlayground bucket="docs" csrfToken="csrf" status={{
    bucket: 'docs', target_table: table.name, enabled: true, indexed: 3, state: 'ready',
    policy_id: 'docs', generation: 1, provider_fingerprint: 'fp', pending: 0, failed: 0,
    revision: 1, max_object_bytes: 100,
  }} />);
  const user = userEvent.setup();
  if (mode === 'explicit') await user.type(await screen.findByLabelText('Dense Vector'), '1,2,3,4');
  else await user.type(await screen.findByRole('textbox', { name: /query/i }), 'raft');
  await user.click(screen.getByRole('button', { name: 'Run Search' }));
  expect(search.mock.lastCall?.[1]).toMatchObject({
    dense_index: mode === 'sparse' ? null : dense.name,
    dense_vector: mode === 'explicit' ? [1, 2, 3, 4] : null,
    sparse_index: mode === 'explicit' ? null : sparse_indexes[0]?.name ?? null,
    text_query: mode === 'explicit' ? null : 'raft',
  });
  if (bound) expect(await screen.findByText(/offline.*2.*cache hit/i)).toBeVisible();
});

function makeHits(count: number): HybridScoredItem[] {
  return Array.from({ length: count }, (_, i) => ({
    key: { pk: { String: `doc#${i + 1}` } },
    score: 0.99 - i * 0.05,
    dense_rank: i + 1,
    sparse_rank: i + 2,
    item: { title: { S: `Result ${i + 1}` }, embedding: { V: [0.1, 0.2] } },
  }));
}

// A preview may read an array's length, never its elements or toJSON.
function lengthOnly<T>(values: T[]): T[] {
  return new Proxy(values, {
    get(target, key, receiver) {
      if (key !== 'length') throw new Error(`Unexpected collection access: ${String(key)}`);
      return Reflect.get(target, key, receiver);
    },
  });
}

function trackRecord(record: Record<string, unknown>) {
  const enumerated = new Set<PropertyKey>();
  const read = new Set<PropertyKey>();
  const value = new Proxy(record, {
    getOwnPropertyDescriptor(target, key) {
      enumerated.add(key);
      return Reflect.getOwnPropertyDescriptor(target, key);
    },
    get(target, key, receiver) {
      read.add(key);
      return Reflect.get(target, key, receiver);
    },
  });
  return { value, enumerated, read };
}

function deferredSearch() {
  let resolve!: (response: HybridSearchResponse) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<HybridSearchResponse>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const PAYLOAD_INDEXES = [
  ...SAMPLE_TABLE.payload_indexes,
  { name: 'price_idx', attribute: 'price', field_type: 'Numeric' },
  { name: 'active_idx', attribute: 'active', field_type: 'Bool' },
  { name: 'tags_idx', attribute: 'tags', field_type: 'TagSet' },
];

describe('components/shared/vectorQuery helpers', () => {
  it('clamps topK', () => {
    expect(clampTopK('0')).toBe(10);
    expect(clampTopK('-5')).toBe(1);
    expect(clampTopK('abc')).toBe(10);
    expect(clampTopK('42')).toBe(42);
    expect(clampTopK('9999')).toBe(1024);
  });

  it('requires a dense vector unless optional and preserves all numeric positions', () => {
    expect(parseVectorInput('  ', 4, true)).toBeNull();
    expect(parseVectorInput('', undefined, true)).toBeNull();
    expect(() => parseVectorInput('  ', 4, false)).toThrow('Dense vector is required');
    expect(parseVectorInput('0, -2.5, +.3, 4e-2', 4, false)).toEqual([0, -2.5, 0.3, 0.04]);
    expect(() => parseVectorInput('1', undefined, false)).toThrow('Select a dense vector index');
  });

  it.each([
    '0.1, 0.2, bad, 0.3',
    'nan, invalid',
    '1,,2,3',
    ',1,2,3',
    '1,2,3,',
    '1,2, ,3',
    '1,2,3,Infinity',
    '1,2,3,1e309',
    '1,2,3,1e39',
    '1,2,3,0x10',
    '1,2,3',
    '1,2,3,4,5',
  ])('rejects malformed or wrong-dimension dense input %j even when optional', (raw) => {
    expect(() => parseVectorInput(raw, 4, false)).toThrow();
    expect(() => parseVectorInput(raw, 4, true)).toThrow();
  });

  it('parses multi-vector rows in order and requires a selected index', () => {
    expect(parseMultiVectorInput('[[0, -0.2], [0.3, 4e-1]]', 2, 'Invalid multi-vector')).toEqual([
      [0, -0.2],
      [0.3, 0.4],
    ]);
    expect(() => parseMultiVectorInput('[[0, 1]]', undefined, 'Invalid multi-vector')).toThrow(
      'Select a multi-vector index',
    );
  });

  it.each([
    '',
    '{bad',
    '{}',
    'null',
    '[]',
    '[1, 2]',
    '[[]]',
    '[[1, 2], [3]]',
    '[[1, 2, 3]]',
    '[[1, "2"]]',
    '[[null, 2]]',
    '[[true, 2]]',
    '[[[1], 2]]',
    '[[1e309, 2]]',
    '[[1e39, 2]]',
  ])('rejects malformed multi-vector input %j', (raw) => {
    expect(() => parseMultiVectorInput(raw, 2, 'Invalid multi-vector')).toThrow();
  });

  it('builds typed payload filters with explicit absent bounds and no-filter semantics', () => {
    expect(buildPayloadFilter('', 'none', 'acme', '', [])).toBeNull();
    expect(() => buildPayloadFilter('', 'eq', 'acme', '', [])).toThrow(
      'Select an indexed payload attribute',
    );
    expect(buildPayloadFilter('unknown', 'none', 'bad', '', PAYLOAD_INDEXES)).toBeNull();
    for (const text of ['0042', ' acme ', 'true', '5', '']) {
      expect(buildPayloadFilter('tenant', 'eq', text, '', PAYLOAD_INDEXES)).toEqual({
        Eq: { attribute: 'tenant', value: { Keyword: text } },
      });
    }
    for (const [text, value] of Object.entries({
      '5': { Int: 5 }, '5.0': { Int: 5 }, '-3': { Int: -3 }, '007': { Int: 7 }, '4.2e1': { Int: 42 }, '0.5': { Float: 0.5 },
      '1e21': { Float: 1e21 }, '9007199254740993': { Int: 2 ** 53 }, '9223372036854775808': { Float: 2 ** 63 },
    })) {
      expect(buildPayloadFilter('price', 'eq', text, '', PAYLOAD_INDEXES)).toEqual({
        Eq: { attribute: 'price', value },
      });
    }
    expect(buildPayloadFilter('active', 'booleq', ' TRUE ', '', PAYLOAD_INDEXES)).toEqual({
      BoolEq: { attribute: 'active', value: true },
    });
    expect(buildPayloadFilter('active', 'booleq', 'false', '', PAYLOAD_INDEXES)).toEqual({
      BoolEq: { attribute: 'active', value: false },
    });
    expect(buildPayloadFilter('price', 'range', '10', '500', PAYLOAD_INDEXES)).toEqual({
      Range: { attribute: 'price', min: 10, max: 500 },
    });
    expect(buildPayloadFilter('price', 'range', ' ', '0', PAYLOAD_INDEXES)).toEqual({
      Range: { attribute: 'price', min: null, max: 0 },
    });
    expect(buildPayloadFilter('price', 'range', '0', ' ', PAYLOAD_INDEXES)).toEqual({
      Range: { attribute: 'price', min: 0, max: null },
    });
    expect(buildPayloadFilter('price', 'range', '0', '0', PAYLOAD_INDEXES)).toEqual({
      Range: { attribute: 'price', min: 0, max: 0 },
    });
    expect(buildPayloadFilter('tags', 'tag', 'ml, rag, nvme', '', PAYLOAD_INDEXES)).toEqual({
      TagContainsAny: { attribute: 'tags', tags: ['ml', 'rag', 'nvme'] },
    });
  });

  it.each<[string, PayloadOpKind, string, string]>([
    ['price', 'eq', '', ''],
    ['price', 'eq', 'bad', ''],
    ['price', 'eq', 'Infinity', ''],
    ['price', 'eq', '0x10', ''],
    ['price', 'range', 'bad', '500'],
    ['price', 'range', '10', 'bad'],
    ['price', 'range', '', '1e309'],
    ['price', 'range', '', ''],
    ['price', 'range', '20', '10'],
    ['active', 'booleq', '', ''],
    ['active', 'booleq', 'yes', ''],
    ['active', 'booleq', '1', ''],
    ['active', 'booleq', 'flase', ''],
    ['tags', 'tag', '', ''],
    ['tags', 'tag', 'ml, , rag', ''],
    ['tags', 'tag', 'ml,', ''],
    ['tenant', 'range', '10', '20'],
    ['tenant', 'booleq', 'true', ''],
    ['tenant', 'tag', 'ml', ''],
    ['active', 'eq', 'true', ''],
    ['tags', 'eq', 'ml', ''],
    ['missing', 'eq', '42', ''],
    ['', 'eq', '42', ''],
  ])('rejects invalid payload filter (%s, %s, %j, %j)', (attribute, op, min, max) => {
    expect(() => buildPayloadFilter(attribute, op, min, max, PAYLOAD_INDEXES)).toThrow();
  });

  it('formats attribute summaries and item previews', () => {
    expect(formatAttrSummary(null)).toBe('-');
    expect(formatAttrSummary('plain')).toBe('plain');
    expect(formatAttrSummary(0)).toBe('0');
    expect(formatAttrSummary(false)).toBe('false');
    expect(formatAttrSummary('Null')).toBe('Null');
    expect(formatAttrSummary({ S: 'hello' })).toBe('hello');
    expect(formatAttrSummary({ S: '' })).toBe('');
    expect(formatAttrSummary({ N: '7.0e-2' })).toBe('7.0e-2');
    expect(formatAttrSummary({ Bool: true })).toBe('true');
    expect(formatAttrSummary({ Bool: false })).toBe('false');
    expect(formatAttrSummary({ Ss: ['a', 'b', 'c', 'd', 'e'] })).toBe('[string set(5)]');
    expect(formatAttrSummary({ V: [1, 2, 3] })).toBe('[vec(3)]');
    expect(formatAttrSummary({ SV: [[1, 0.5], [2, 0.25]] })).toBe('[sparse(2)]');
    expect(formatAttrSummary({ MV: [[1]] })).toBe('[mv(1)]');

    expect(formatItemPreview(undefined)).toBe('-');
    expect(formatItemPreview(null)).toBe('-');
    expect(formatItemPreview({})).toBe('-');
    expect(formatItemPreview(Object.create({ inherited: { S: 'hidden' } }))).toBe('-');
    expect(
      formatItemPreview({
        embedding: { V: [0.1] },
        tokens: { MV: [[0.2]] },
        title: { S: 'Doc' },
        score: { N: '10' },
      }),
    ).toBe('embedding=[vec(1)] · tokens=[mv(1)] · title=Doc · score=10');
  });

  it('summarizes large collections and embeddings without accessing elements', () => {
    expect(formatAttrSummary({ B: lengthOnly(Array(65536).fill(255)) })).toBe('[bytes(65536)]');
    expect(formatAttrSummary({ L: lengthOnly(Array(4096).fill({ S: 'document' })) })).toBe(
      '[list(4096)]',
    );
    expect(
      formatAttrSummary({ Ss: lengthOnly(Array.from({ length: 1024 }, (_, i) => `tag${i}`)) }),
    ).toBe('[string set(1024)]');
    expect(formatAttrSummary({ Ns: lengthOnly(['1', '2']) })).toBe('[number set(2)]');
    expect(formatAttrSummary({ Bs: lengthOnly([[1], [2]]) })).toBe('[binary set(2)]');
    expect(formatAttrSummary({ V: lengthOnly(Array(4096).fill(0.25)) })).toBe('[vec(4096)]');
    expect(
      formatAttrSummary({ SV: lengthOnly(Array.from({ length: 1024 }, (_, i) => [i, 0.5])) }),
    ).toBe('[sparse(1024)]');
    expect(formatAttrSummary({ MV: lengthOnly(Array(256).fill(Array(128).fill(0.25))) })).toBe(
      '[mv(256)]',
    );
    expect(formatAttrSummary({ L: [] })).toBe('[list(0)]');
    expect(formatAttrSummary({ B: [] })).toBe('[bytes(0)]');
    const unknown = {
      toJSON: () => {
        throw new Error('Must not serialize unknown objects');
      },
    };
    expect(formatAttrSummary(unknown)).toBe('[object]');
    expect(formatAttrSummary({ S: unknown })).toBe('-');
  });

  it('counts only a bounded prefix of map keys, without reading child values', () => {
    const map = trackRecord(
      Object.fromEntries(
        Array.from({ length: 4096 }, (_, i) => [`field${i}`, { L: [{ S: 'nested' }] }]),
      ),
    );
    expect(formatAttrSummary({ M: map.value })).toBe('[map(32+)]');
    expect(map.enumerated.size).toBe(33);
    expect(map.read.size).toBe(0);
    expect(formatAttrSummary({ M: {} })).toBe('[map(0)]');
    expect(
      formatAttrSummary({
        M: Object.fromEntries(Array.from({ length: 32 }, (_, i) => [`field${i}`, { S: 'value' }])),
      }),
    ).toBe('[map(32)]');
  });

  it('stops enumeration and value reads after the first four attributes', () => {
    const item = trackRecord(
      Object.fromEntries(Array.from({ length: 4096 }, (_, i) => [`field${i}`, { N: String(i) }])),
    );
    expect(formatItemPreview(item.value)).toBe('field0=0 · field1=1 · field2=2 · field3=3');
    expect([...item.enumerated]).toEqual(['field0', 'field1', 'field2', 'field3']);
    expect([...item.read]).toEqual(['field0', 'field1', 'field2', 'field3']);
  });

  it('caps scalar and name lengths, preserves Unicode pairs, and stops on the overall budget', () => {
    expect(formatAttrSummary({ S: 'a'.repeat(80) })).toBe('a'.repeat(80));
    expect(formatAttrSummary({ S: 'a'.repeat(400000) })).toBe(`${'a'.repeat(79)}…`);
    expect(formatAttrSummary('😀'.repeat(80))).toBe(`${'😀'.repeat(39)}…`);
    expect(formatItemPreview({ ['k'.repeat(32)]: { Bool: false } })).toBe(
      `${'k'.repeat(32)}=false`,
    );
    expect(formatItemPreview({ ['k'.repeat(4096)]: { S: 'x' } })).toBe(`${'k'.repeat(31)}…=x`);

    const names = ['a', 'b', 'c', 'd'].map((char) => char.repeat(4096));
    const item = trackRecord(Object.fromEntries(names.map((name) => [name, { S: 'x'.repeat(4096) }])));
    const preview = formatItemPreview(item.value);
    expect(preview.length).toBe(256);
    expect(preview.endsWith('…')).toBe(true);
    expect([...item.enumerated]).toEqual(names.slice(0, 3));
    expect([...item.read]).toEqual(names.slice(0, 3));
  });

  it.each([
    ['rrf', '60', '0.5', '0.5', { Rrf: { k: 60 } }, null], ['rrf', '0', '0.5', '0.5', null, /from 1 to 10000/],
    ['weighted_linear', '60', '0.2', '0.8', { WeightedLinear: { dense_weight: 0.2, sparse_weight: 0.8 } }, null], ['weighted_linear', '60', '0', '0', null, /one must be above 0/],
  ] as const)('validates fusion %s/%s/%s/%s', (m, k, d, s, ok, err) => {
    if (err) expect(() => parseFusionStrategy(m, k, d, s)).toThrow(err); else expect(parseFusionStrategy(m, k, d, s)).toEqual(ok);
  });
  it('writes every query error in the language of the console', () => {
    const bad = [
      () => parseVectorInput('1, 2, 3', 2, false),
      () => parseVectorInput('1, x', 2, false),
      () => parseVectorInput('1, 1e39', 2, false),
      () => parseMultiVectorInput('[[1, 2], [3]]', 2, ''),
      () => buildPayloadFilter('price', 'range', '2', '1', PAYLOAD_INDEXES),
      () => buildPayloadFilter('price', 'range', 'x', '', PAYLOAD_INDEXES),
      () => parseFusionStrategy('rrf', '0', '', ''),
      () => parseFusionStrategy('weighted_linear', '', '0', '0'),
    ];
    setLocale('ko');
    for (const run of bad) expect(run).toThrow(/[가-힣]{2}/);
    setLocale('en');
    for (const run of bad) expect(run).toThrow(/^[ -~]+$/);
  });
  it('reads chunk attrs and signs the whole search, with every field in the spelling of the table service', () => {
    expect([readStringAttr({ object_key: { S: 'docs/a.md' } }, 'object_key'), readNumberAttr({ chunk_index: { N: '2' } }, 'chunk_index')]).toEqual(['docs/a.md', 2]);
    const q = { dense_vector: [1e-7], sparse_index: null, text_query: "it's $x", top_k: 9, explain: false };
    const fusion = { WeightedLinear: { dense_weight: 0.2, sparse_weight: 0.8 } };
    const payload_filter = { Range: { attribute: 'price', min: 1, max: null } };
    const body = hybridSearchBody('rag.my bucket', { ...q, fusion, payload_filter });
    const command = tableCommand('HybridSearch', body);
    expect(command).toMatch(/:gamjavector"[^]* X-Amz-Target:GamjaVector_20260101.HybridSearch [^]*--url "\${AWS_ENDPOINT_URL_DYNAMODB:\?}"/);
    expect(command).toContain(`'{"TableName":"rag.my bucket","DenseVector":[1e-7],"TextQuery":"it'\\''s $x","TopK":9,"Explain":false,"Fusion":{"WeightedLinear":{"dense_weight":0.2,"sparse_weight":0.8}},"PayloadFilter":{"Range":{"attribute":"price","min":1,"max":null}}}'`);
    expect(command).not.toMatch(/cookie|csrf|origin|console/i);
  });
});

it('admin workbench renders bounded previews of large results only on the current page', async () => {
  vi.clearAllMocks();
  const user = userEvent.setup();
  const map = trackRecord(
    Object.fromEntries(Array.from({ length: 4096 }, (_, i) => [`field${i}`, { S: 'document' }])),
  );
  const attributes = [
    { binary: { B: lengthOnly(Array(65536).fill(255)) } },
    { list: { L: lengthOnly(Array(4096).fill({ S: 'document' })) } },
    { document: { M: map.value } },
    { embedding: { V: lengthOnly(Array(4096).fill(0.25)) } },
    { tokens: { MV: lengthOnly(Array(256).fill(Array(128).fill(0.25))) } },
    { active: { Bool: false } },
  ];
  const tracked = attributes.map((attr, i) =>
    trackRecord({ title: { S: `Result ${i + 1}` }, ...attr }),
  );
  const items = makeHits(6).map((hit, i) => ({ ...hit, item: tracked[i].value }));
  vi.mocked(api.hybridSearchTable).mockResolvedValueOnce({
    table: SAMPLE_TABLE.name,
    table_id: SAMPLE_TABLE.table_id,
    items,
    plan: null,
  });
  wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);
  await user.click(screen.getByRole('button', { name: 'Search' }));
  expect(await screen.findByText('title=Result 1 · binary=[bytes(65536)]')).toBeInTheDocument();
  expect(screen.getByText('title=Result 2 · list=[list(4096)]')).toBeInTheDocument();
  expect(screen.getByText('title=Result 3 · document=[map(32+)]')).toBeInTheDocument();
  expect(screen.getByText('title=Result 4 · embedding=[vec(4096)]')).toBeInTheDocument();
  expect(screen.getByText('title=Result 5 · tokens=[mv(256)]')).toBeInTheDocument();
  expect(screen.getByText('1-5 / 6')).toBeInTheDocument();
  expect(map.enumerated.size).toBe(33);
  expect(map.read.size).toBe(0);
  expect(tracked[5].read.size).toBe(0);
  expect(tracked[5].enumerated.size).toBe(0);
  for (const row of tracked.slice(0, 5)) {
    expect(row.enumerated.size).toBe(2);
    expect(row.read.size).toBe(2);
  }

  await user.click(screen.getByRole('button', { name: 'Next page' }));
  expect(screen.getByText('title=Result 6 · active=false')).toBeInTheDocument();
  expect(screen.queryByText('title=Result 1 · binary=[bytes(65536)]')).not.toBeInTheDocument();
  expect(screen.getByText('6-6 / 6')).toBeInTheDocument();
  expect([...tracked[5].read]).toEqual(['title', 'active']);
  expect(api.hybridSearchTable).toHaveBeenCalledTimes(1);
  expect(vi.mocked(api.hybridSearchTable).mock.calls[0][1]).toMatchObject({ include_item: true });
});

describe('Admin VectorWorkbench interactive modes, validation, pagination, and errors', () => {
  const tableWithPayloads: TableOverviewView = {
    ...SAMPLE_TABLE,
    payload_indexes: [
      ...SAMPLE_TABLE.payload_indexes,
      { name: 'category_idx', attribute: 'category', field_type: 'Keyword' },
    ],
  };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('runs Dense RaBitQ4 search, renders QueryPlanBanner, paginates >5 hits, and toggles Explain', async () => {
    const user = userEvent.setup();
    vi.mocked(api.hybridSearchTable).mockResolvedValue({
      table: 'docs_rag',
      table_id: 1,
      items: makeHits(6),
      plan: {
        execution_path: 'IvfRaBitQ4',
        estimated_candidates: 128,
        selectivity_bps: 8500,
      },
    });

    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    // Toggle Explain off before running
    await user.click(screen.getByRole('switch', { name: 'Show how the search ran' }));
    await user.click(screen.getByRole('button', { name: 'Search' }));

    await waitFor(() =>
      expect(api.hybridSearchTable).toHaveBeenCalledWith(
        'docs_rag',
        expect.objectContaining({
          dense_index: 'vec_idx',
          dense_vector: [0.1, 0.2, 0.3, 0.4],
          sparse_index: null,
          text_query: null,
          fusion: null,
          explain: false,
          top_k: 10,
        }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );

    expect(await screen.findByText('IvfRaBitQ4')).toBeInTheDocument();
    expect(screen.getByText('doc#1')).toBeInTheDocument();
    expect(screen.queryByText('doc#6')).not.toBeInTheDocument();

    // Paginate to page 2
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(screen.getByText('doc#6')).toBeInTheDocument();
  });

  it('switches to BM25 RRF and Payload PreFilterExact modes and builds matching query payloads', async () => {
    const user = userEvent.setup();
    vi.mocked(api.hybridSearchTable).mockResolvedValue({
      table: 'docs_rag',
      table_id: 1,
      items: [],
      plan: null,
    });

    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    // Switch to BM25 RRF
    await user.click(screen.getByRole('combobox', { name: 'Search by' }));
    await user.click(await screen.findByRole('option', { name: 'Vector and text (BM25)' }));

    await user.click(screen.getByRole('button', { name: 'Search' }));
    await waitFor(() =>
      expect(api.hybridSearchTable).toHaveBeenCalledWith(
        'docs_rag',
        expect.objectContaining({
          sparse_index: 'bm25_idx',
          text_query: 'nvme latency',
          fusion: { Rrf: { k: 60 } },
        }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );

    // Switch to Payload PreFilterExact (auto-selects Eq operator)
    await user.click(screen.getByRole('combobox', { name: 'Search by' }));
    await user.click(await screen.findByRole('option', { name: 'Vector with exact filter' }));

    const filterInput = screen.getByPlaceholderText('acme / 100 / true');
    await waitFor(() => expect(filterInput).toBeEnabled());
    await user.type(filterInput, ' 007 ');
    await user.click(screen.getByRole('button', { name: 'Search' }));

    await waitFor(() =>
      expect(api.hybridSearchTable).toHaveBeenLastCalledWith(
        'docs_rag',
        wire.hybrid_search_request,
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );
  });

  it('shows the stored text around the searched word, its ranks and the score', async () => {
    const user = userEvent.setup();
    const [hit] = makeHits(1);
    vi.mocked(api.hybridSearchTable).mockResolvedValue({
      table: 'docs_rag',
      table_id: 1,
      items: [{ ...hit, item: { body: { S: `${'x '.repeat(400)}Latency (p99) is 2 ms` } } }],
      plan: null,
    });
    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);
    await user.click(screen.getByRole('combobox', { name: 'Search by' }));
    await user.click(await screen.findByRole('option', { name: 'Vector and text (BM25)' }));
    await user.clear(screen.getByRole('textbox', { name: 'Words to find' }));
    await user.type(screen.getByRole('textbox', { name: 'Words to find' }), '(p99 latency');
    await user.click(screen.getByRole('button', { name: 'Search' }));

    const result = await screen.findByRole('listitem');
    expect(result).toHaveTextContent(/^1doc#1Score 0\.9900…(x )+Latency \(p99\) is 2 ms/);
    expect(result).toHaveTextContent('Vector rank 1, text rank 2');
    expect([...result.querySelectorAll('mark')].map((mark) => mark.textContent)).toEqual([
      'Latency',
      '(p99',
    ]);
  });

  it.each(['Vector', 'Vector and text (BM25)', 'Vector with exact filter', 'Multi-vector (ColBERT)'])(
    'exposes and submits each selected payload attribute in %s',
    async (mode) => {
      const user = userEvent.setup();
      const response = {
        table: tableWithPayloads.name,
        table_id: tableWithPayloads.table_id,
        items: [],
        plan: null,
      };
      vi.mocked(api.hybridSearchTable).mockResolvedValue(response);
      vi.mocked(api.multiVecSearchTable).mockResolvedValue(response);
      const search = mode === 'Multi-vector (ColBERT)' ? api.multiVecSearchTable : api.hybridSearchTable;
      wrap(<VectorWorkbench tables={[tableWithPayloads]} csrfToken="csrf-admin" />);

      if (mode !== 'Vector') {
        await user.click(screen.getByRole('combobox', { name: 'Search by' }));
        await user.click(await screen.findByRole('option', { name: mode }));
      }

      const attribute = screen.getByRole('combobox', { name: 'Payload Attribute' });
      const operator = screen.getByRole('combobox', { name: 'Payload filter operator' });
      const value = screen.getByPlaceholderText('acme / 100 / true');
      const run = screen.getByRole('button', { name: 'Search' });
      expect(attribute).toBeVisible();
      expect(attribute).toBeEnabled();
      expect(attribute).toHaveTextContent('tenant (Keyword)');
      expect(operator).toBeVisible();
      expect(value).toBeVisible();
      if (mode !== 'Vector with exact filter') {
        await user.click(operator);
        await user.click(await screen.findByRole('option', { name: 'Eq' }));
      }
      expect(operator).toHaveTextContent('Eq');
      fireEvent.change(value, { target: { value: 'acme' } });

      await user.click(run);
      expect(search).toHaveBeenLastCalledWith(
        tableWithPayloads.name,
        expect.objectContaining({ payload_filter: { Eq: { attribute: 'tenant', value: { Keyword: 'acme' } } } }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      );

      await user.click(attribute);
      await user.click(await screen.findByRole('option', { name: 'category (Keyword)' }));
      expect(attribute).toHaveTextContent('category (Keyword)');
      expect(operator).toHaveTextContent('Eq');
      expect(value).toHaveValue('acme');
      await user.click(run);
      expect(search).toHaveBeenLastCalledWith(
        tableWithPayloads.name,
        expect.objectContaining({ payload_filter: { Eq: { attribute: 'category', value: { Keyword: 'acme' } } } }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      );

      await user.click(operator);
      await user.click(await screen.findByRole('option', { name: 'No filter' }));
      expect(operator).toHaveTextContent('No filter');
      expect(value).toBeDisabled();
      await user.click(run);
      expect(search).toHaveBeenLastCalledWith(
        tableWithPayloads.name,
        expect.objectContaining({ payload_filter: null }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      );
      expect(search).toHaveBeenCalledTimes(3);
    },
  );

  it('retains the visible filter across mode transitions and defaults an inactive filter on entering PreFilterExact', async () => {
    const user = userEvent.setup();
    wrap(<VectorWorkbench tables={[tableWithPayloads]} csrfToken="csrf-admin" />);

    const switchMode = async (mode: string) => {
      await user.click(screen.getByRole('combobox', { name: 'Search by' }));
      await user.click(await screen.findByRole('option', { name: mode }));
    };

    await user.click(screen.getByRole('combobox', { name: 'Payload Attribute' }));
    await user.click(await screen.findByRole('option', { name: 'category (Keyword)' }));
    await user.click(screen.getByRole('combobox', { name: 'Payload filter operator' }));
    await user.click(await screen.findByRole('option', { name: 'Eq' }));
    fireEvent.change(screen.getByPlaceholderText('acme / 100 / true'), {
      target: { value: 'docs' },
    });

    for (const mode of ['Vector and text (BM25)', 'Multi-vector (ColBERT)', 'Vector with exact filter', 'Vector']) {
      await switchMode(mode);
      expect(screen.getByRole('combobox', { name: 'Payload Attribute' })).toHaveTextContent(
        'category (Keyword)',
      );
      expect(screen.getByRole('combobox', { name: 'Payload filter operator' })).toHaveTextContent('Eq');
      expect(screen.getByPlaceholderText('acme / 100 / true')).toHaveValue('docs');
    }

    await user.click(screen.getByRole('combobox', { name: 'Payload filter operator' }));
    await user.click(await screen.findByRole('option', { name: 'No filter' }));
    for (const mode of ['Vector and text (BM25)', 'Multi-vector (ColBERT)']) {
      await switchMode(mode);
      expect(screen.getByRole('combobox', { name: 'Payload filter operator' })).toHaveTextContent(
        'No filter',
      );
    }

    await switchMode('Vector with exact filter');
    expect(screen.getByRole('combobox', { name: 'Payload Attribute' })).toHaveTextContent(
      'category (Keyword)',
    );
    expect(screen.getByRole('combobox', { name: 'Payload filter operator' })).toHaveTextContent('Eq');
    expect(screen.getByPlaceholderText('acme / 100 / true')).toHaveValue('docs');
  });

  it('does not submit the previous attribute when switching to a table with no payload indexes', async () => {
    const user = userEvent.setup();
    const table: TableOverviewView = {
      ...SAMPLE_TABLE,
      name: 'without_payloads',
      table_id: SAMPLE_TABLE.table_id + 1,
      payload_indexes: [],
    };
    vi.mocked(api.multiVecSearchTable).mockResolvedValue({
      table: table.name,
      table_id: table.table_id,
      items: [],
      plan: null,
    });
    wrap(<VectorWorkbench tables={[tableWithPayloads, table]} csrfToken="csrf-admin" />);

    await user.click(screen.getByRole('combobox', { name: 'Search by' }));
    await user.click(await screen.findByRole('option', { name: 'Vector with exact filter' }));
    await user.click(screen.getByRole('combobox', { name: 'Search by' }));
    await user.click(await screen.findByRole('option', { name: 'Multi-vector (ColBERT)' }));

    await user.click(screen.getByRole('combobox', { name: 'Payload Attribute' }));
    await user.click(await screen.findByRole('option', { name: 'category (Keyword)' }));
    fireEvent.change(screen.getByPlaceholderText('acme / 100 / true'), {
      target: { value: 'docs' },
    });
    await user.click(screen.getByRole('combobox', { name: 'Table' }));
    await user.click(await screen.findByRole('option', { name: table.name }));

    expect(screen.getByRole('combobox', { name: 'Payload Attribute' })).toBeDisabled();
    expect(screen.getByRole('combobox', { name: 'Payload Attribute' })).toHaveTextContent('None');
    expect(screen.getByRole('combobox', { name: 'Payload filter operator' })).toHaveTextContent(
      'No filter',
    );
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(api.multiVecSearchTable).toHaveBeenCalledWith(
      table.name,
      expect.objectContaining({ payload_filter: null }),
      'csrf-admin',
      { signal: expect.any(AbortSignal) },
    );
  });

  it('validates ColBERT MaxSim JSON input inline and runs multiVecSearchTable on valid input', async () => {
    const user = userEvent.setup();
    vi.mocked(api.multiVecSearchTable).mockResolvedValue({
      table: 'docs_rag',
      table_id: 1,
      items: makeHits(1),
      plan: { execution_path: 'ColBertMaxSim', estimated_candidates: 16, selectivity_bps: 10000 },
    });

    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    await user.click(screen.getByRole('combobox', { name: 'Search by' }));
    await user.click(await screen.findByRole('option', { name: 'Multi-vector (ColBERT)' }));

    const mvInput = screen.getByPlaceholderText('[[0.1, 0.2], [0.3, 0.4]]');
    fireEvent.change(mvInput, { target: { value: '[]' } });
    await user.click(screen.getByRole('button', { name: 'Search' }));

    expect(
      await screen.findByText('Multi-vector query must be a non-empty JSON array of vectors'),
    ).toBeInTheDocument();
    expect(api.multiVecSearchTable).not.toHaveBeenCalled();

    fireEvent.change(mvInput, { target: { value: '[[0.5, 0.5]]' } });
    await user.click(screen.getByRole('button', { name: 'Search' }));

    await waitFor(() =>
      expect(api.multiVecSearchTable).toHaveBeenCalledWith(
        'docs_rag',
        expect.objectContaining({
          index_name: 'colbert_idx',
          query_vectors: [[0.5, 0.5]],
        }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );
    expect(await screen.findByText('ColBertMaxSim')).toBeInTheDocument();
  });

  it.each(['table', 'mode'] as const)(
    'cancels a submitted ordinary query when the %s changes and ignores its late result',
    async (selection) => {
      const user = userEvent.setup();
      const first = deferredSearch();
      const second = deferredSearch();
      const otherTable: TableOverviewView = { ...SAMPLE_TABLE, table_id: 2, name: 'other_rag' };
      const hybridSearch = vi.mocked(api.hybridSearchTable);
      const multiVecSearch = vi.mocked(api.multiVecSearchTable);
      hybridSearch.mockReturnValueOnce(first.promise);
      if (selection === 'table') {
        hybridSearch.mockReturnValueOnce(second.promise);
      } else {
        multiVecSearch.mockReturnValueOnce(second.promise);
      }

      wrap(<VectorWorkbench tables={[SAMPLE_TABLE, otherTable]} csrfToken="csrf-admin" />);

      await user.click(screen.getByRole('button', { name: 'Search' }));
      const firstSignal = hybridSearch.mock.calls[0][3]?.signal;
      expect(firstSignal?.aborted).toBe(false);

      const tableChanged = selection === 'table';
      const newTable = tableChanged ? otherTable : SAMPLE_TABLE;
      await user.click(screen.getByRole('combobox', {
        name: tableChanged ? 'Table' : 'Search by',
      }));
      await user.click(await screen.findByRole('option', {
        name: tableChanged ? otherTable.name : 'Multi-vector (ColBERT)',
      }));

      expect(firstSignal?.aborted).toBe(true);
      const run = screen.getByRole('button', { name: 'Search' });
      expect(run).toBeEnabled();
      await user.click(run);
      const newCall = tableChanged ? hybridSearch.mock.calls[1] : multiVecSearch.mock.calls[0];
      expect(newCall[0]).toBe(newTable.name);
      expect(newCall[3]?.signal?.aborted).toBe(false);

      await act(async () => {
        first.resolve({
          table: SAMPLE_TABLE.name,
          table_id: SAMPLE_TABLE.table_id,
          items: makeHits(1),
          plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
        });
      });
      expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
      expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
      expect(run).toBeDisabled();

      await act(async () => {
        second.resolve({
          table: newTable.name,
          table_id: newTable.table_id,
          items: makeHits(2).slice(1),
          plan: null,
        });
      });
      expect(screen.getByText('doc#2')).toBeInTheDocument();
      expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
      expect(run).toBeEnabled();
    },
  );

  it('invalidates a pending multi-vector query on an invalid edit even without a replacement request', async () => {
    const user = userEvent.setup();
    const pending = deferredSearch();
    const multiVecSearch = vi.mocked(api.multiVecSearchTable);
    multiVecSearch.mockReturnValueOnce(pending.promise);
    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    await user.click(screen.getByRole('combobox', { name: 'Search by' }));
    await user.click(await screen.findByRole('option', { name: 'Multi-vector (ColBERT)' }));
    const run = screen.getByRole('button', { name: 'Search' });
    await user.click(run);
    const signal = multiVecSearch.mock.calls[0][3]?.signal;
    expect(signal?.aborted).toBe(false);

    fireEvent.change(screen.getByPlaceholderText('[[0.1, 0.2], [0.3, 0.4]]'), {
      target: { value: '[]' },
    });
    expect(signal?.aborted).toBe(true);
    await act(async () => {
      pending.resolve({
        table: SAMPLE_TABLE.name,
        table_id: SAMPLE_TABLE.table_id,
        items: makeHits(1),
        plan: { execution_path: 'ColBertMaxSim', estimated_candidates: 16, selectivity_bps: 10000 },
      });
    });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('ColBertMaxSim')).not.toBeInTheDocument();
    expect(run).toBeEnabled();

    await user.click(run);
    expect(
      await screen.findByText('Multi-vector query must be a non-empty JSON array of vectors'),
    ).toBeInTheDocument();
    expect(multiVecSearch).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('ColBertMaxSim')).not.toBeInTheDocument();
  });

  it('hides successful hits and plans on edits, edit-and-revert, and a failed replacement', async () => {
    const user = userEvent.setup();
    const failed = deferredSearch();
    vi.mocked(api.hybridSearchTable)
      .mockResolvedValueOnce({
        table: SAMPLE_TABLE.name,
        table_id: SAMPLE_TABLE.table_id,
        items: makeHits(1),
        plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
      })
      .mockReturnValueOnce(failed.promise);
    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    const run = screen.getByRole('button', { name: 'Search' });
    await user.click(run);
    expect(await screen.findByText('doc#1')).toBeInTheDocument();
    expect(screen.getByText('IvfRaBitQ4')).toBeInTheDocument();

    const input = screen.getByPlaceholderText('0.1, 0.2, 0.3, 0.4');
    fireEvent.change(input, { target: { value: '0.5, 0.6, 0.7, 0.8' } });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
    fireEvent.change(input, { target: { value: '0.1, 0.2, 0.3, 0.4' } });
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    fireEvent.change(input, { target: { value: '0.5, 0.6, 0.7, 0.8' } });

    await user.click(run);
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    await act(async () => failed.reject(new api.ApiError(500)));
    expect(screen.getByText('Search: failed')).toBeInTheDocument();
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
    expect(screen.queryByText('No row matched.')).not.toBeInTheDocument();
  });

  it('clears results for a same-query resubmission, and ignores an aborted error after an edit', async () => {
    const user = userEvent.setup();
    const failed = deferredSearch();
    const stale = deferredSearch();
    vi.mocked(api.hybridSearchTable)
      .mockResolvedValueOnce({
        table: SAMPLE_TABLE.name,
        table_id: SAMPLE_TABLE.table_id,
        items: makeHits(1),
        plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
      })
      .mockReturnValueOnce(failed.promise)
      .mockReturnValueOnce(stale.promise);
    wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);

    const run = screen.getByRole('button', { name: 'Search' });
    await user.click(run);
    expect(await screen.findByText('doc#1')).toBeInTheDocument();

    await user.click(run);
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
    await act(async () => failed.reject(new api.ApiError(500)));
    expect(screen.getByText('Search: failed')).toBeInTheDocument();
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();

    await user.click(run);
    const signal = vi.mocked(api.hybridSearchTable).mock.calls[2][3]?.signal;
    await user.click(screen.getByRole('switch', { name: 'Show how the search ran' }));
    expect(signal?.aborted).toBe(true);
    await act(async () => stale.reject(new api.ApiError(429)));
    expect(screen.queryByText('Search: refused')).not.toBeInTheDocument();
    expect(run).toBeEnabled();
  });

  it('preserves results across table metadata refreshes but invalidates a replaced table identity', async () => {
    const user = userEvent.setup();
    vi.mocked(api.hybridSearchTable).mockResolvedValueOnce({
      table: SAMPLE_TABLE.name,
      table_id: SAMPLE_TABLE.table_id,
      items: makeHits(1),
      plan: null,
    });
    const { rerender } = render(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />, {
      wrapper: NotificationProvider,
    });
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(await screen.findByText('doc#1')).toBeInTheDocument();

    rerender(<VectorWorkbench tables={[{ ...SAMPLE_TABLE }]} csrfToken="csrf-admin" />);
    expect(screen.getByText('doc#1')).toBeInTheDocument();

    const replacement = { ...SAMPLE_TABLE, table_id: SAMPLE_TABLE.table_id + 1 };
    rerender(<VectorWorkbench tables={[replacement]} csrfToken="csrf-admin" />);
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
  });

  it('invalidates a pending no-filter query on an explicit payload attribute edit', async () => {
    const user = userEvent.setup();
    const pending = deferredSearch();
    const search = vi.mocked(api.hybridSearchTable);
    search.mockReturnValueOnce(pending.promise);
    wrap(<VectorWorkbench tables={[tableWithPayloads]} csrfToken="csrf-admin" />);
    const run = screen.getByRole('button', { name: 'Search' });
    await user.click(run);
    expect(search.mock.calls[0][1].payload_filter).toBeNull();
    const signal = search.mock.calls[0][3]?.signal;
    expect(signal?.aborted).toBe(false);

    await user.click(screen.getByRole('combobox', { name: 'Payload Attribute' }));
    await user.click(await screen.findByRole('option', { name: 'category (Keyword)' }));
    expect(signal?.aborted).toBe(true);
    await act(async () =>
      pending.resolve({
        table: tableWithPayloads.name,
        table_id: tableWithPayloads.table_id,
        items: makeHits(1),
        plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
      }),
    );
    expect(run).toBeEnabled();
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
  });

  it('reports a 500 failure and disables Run Search when tables list is empty', async () => {
    const user = userEvent.setup();
    vi.mocked(api.hybridSearchTable).mockRejectedValueOnce(new api.ApiError(500));

    const { rerender } = wrap(<VectorWorkbench tables={[SAMPLE_TABLE]} csrfToken="csrf-admin" />);
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(await screen.findByText('Search: failed')).toBeInTheDocument();

    rerender(
      <TooltipProvider>
        <NotificationProvider>
          <VectorWorkbench tables={[]} csrfToken="csrf-admin" />
        </NotificationProvider>
      </TooltipProvider>,
    );
    expect(screen.getByRole('button', { name: 'Search' })).toBeDisabled();
  });
});

describe('admin workbench metadata defaults', () => {
  const search = vi.mocked(api.hybridSearchTable);

  beforeEach(() => {
    vi.clearAllMocks();
  });

  function workbench(table: TableOverviewView) {
    return (
      <TooltipProvider>
        <NotificationProvider>
          <VectorWorkbench tables={[table]} csrfToken="csrf-admin" />
        </NotificationProvider>
      </TooltipProvider>
    );
  }

  it.each([
    ['sparse_indexes', 'pending'],
    ['sparse_indexes', 'completed'],
    ['multi_vector_indexes', 'pending'],
    ['multi_vector_indexes', 'completed'],
    ['payload_indexes', 'pending'],
    ['payload_indexes', 'completed'],
  ] as const)('preserves a %s initialization during a %s dense query', async (indexes, stage) => {
    const user = userEvent.setup();
    const pending = deferredSearch();
    search.mockReturnValueOnce(pending.promise);

    const table = { ...SAMPLE_TABLE, [indexes]: [] };
    const { rerender } = render(workbench(table));
    const run = screen.getByRole('button', { name: 'Search' });
    await user.click(run);
    expect(search).toHaveBeenCalledTimes(1);
    expect(search.mock.calls[0][1]).toMatchObject({
      dense_index: 'vec_idx',
      sparse_index: null,
      payload_filter: null,
    });
    const signal = search.mock.calls[0][3]?.signal;
    expect(signal?.aborted).toBe(false);
    expect(run).toBeDisabled();

    async function completeAndPaginate() {
      await act(async () =>
        pending.resolve({
          table: table.name,
          table_id: table.table_id,
          items: makeHits(6),
          plan: { execution_path: 'IvfRaBitQ4', estimated_candidates: 128, selectivity_bps: 8500 },
        }),
      );
      expect(screen.getByText('doc#1')).toBeInTheDocument();
      await user.click(screen.getByRole('button', { name: 'Next page' }));
      expect(screen.getByText('doc#6')).toBeInTheDocument();
    }

    if (stage === 'completed') await completeAndPaginate();

    rerender(workbench({ ...table, [indexes]: SAMPLE_TABLE[indexes] }));
    expect(signal?.aborted).toBe(false);
    if (stage === 'pending') {
      expect(run).toBeDisabled();
      await completeAndPaginate();
    }
    expect(screen.getByText('doc#6')).toBeInTheDocument();
    expect(screen.queryByText('doc#1')).not.toBeInTheDocument();
    expect(screen.getByText('IvfRaBitQ4')).toBeInTheDocument();
    expect(run).toBeEnabled();
    expect(search).toHaveBeenCalledTimes(1);

    if (indexes === 'payload_indexes') {
      await user.click(screen.getByRole('combobox', { name: 'Payload filter operator' }));
      await user.click(await screen.findByRole('option', { name: 'Eq' }));
      expect(screen.getByRole('combobox', { name: 'Payload Attribute' })).toHaveTextContent('tenant');
    } else {
      const mode = indexes === 'multi_vector_indexes' ? 'Multi-vector (ColBERT)' : 'Vector and text (BM25)';
      await user.click(screen.getByRole('combobox', { name: 'Search by' }));
      await user.click(await screen.findByRole('option', { name: mode }));
      if (indexes === 'sparse_indexes') {
        expect(screen.getByText(/bm25_idx/)).toBeInTheDocument();
      } else {
        expect(screen.getByRole('combobox', { name: 'Multi-vector index' })).toHaveTextContent('colbert_idx');
      }
    }
    expect(screen.queryByText('doc#6')).not.toBeInTheDocument();
    expect(screen.queryByText('IvfRaBitQ4')).not.toBeInTheDocument();
  });
});

describe('admin workbench rejects malformed queries before requests', () => {
  const table: TableOverviewView = {
    ...SAMPLE_TABLE,
    vector_indexes: [
      ...SAMPLE_TABLE.vector_indexes,
      { ...SAMPLE_TABLE.vector_indexes[0], name: 'dense_3', dimension: 3 },
    ],
    multi_vector_indexes: [
      ...SAMPLE_TABLE.multi_vector_indexes,
      { ...SAMPLE_TABLE.multi_vector_indexes[0], name: 'multi_3', dimensions: 3 },
    ],
    payload_indexes: PAYLOAD_INDEXES,
  };
  const hybridSearch = api.hybridSearchTable;
  const multiSearch = api.multiVecSearchTable;
  const response = { table: table.name, table_id: table.table_id, items: [], plan: null };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(hybridSearch).mockResolvedValue(response);
    vi.mocked(multiSearch).mockResolvedValue(response);
  });

  const renderWorkbench = () => wrap(<VectorWorkbench tables={[table]} csrfToken="csrf-admin" />);

  async function select(
    user: ReturnType<typeof userEvent.setup>,
    label: string,
    option: string | RegExp,
  ) {
    await user.click(screen.getByRole('combobox', { name: label }));
    await user.click(await screen.findByRole('option', { name: option }));
  }

  it('enforces the selected dense dimension and permits only an explicitly blank BM25 dense leg', async () => {
    const user = userEvent.setup();
    renderWorkbench();
    await select(user, 'Vector index', /dense_3/);
    const input = screen.getByDisplayValue('0.1, 0.2, 0.3, 0.4');
    const run = screen.getByRole('button', { name: 'Search' });

    for (const [value, error] of [
      [' ', 'Dense vector is required'],
      ['1, typo, 3', 'Dense vector element 2 must be a finite number'],
      ['1,,3', 'Dense vector element 2 must be a finite number'],
      ['1,2,3,4', 'Dense vector must contain exactly 3 numbers'],
    ]) {
      fireEvent.change(input, { target: { value } });
      await user.click(run);
      expect(await screen.findByText(error)).toBeInTheDocument();
      expect(hybridSearch).not.toHaveBeenCalled();
    }

    fireEvent.change(input, { target: { value: '1, 0, -3e-1' } });
    await user.click(run);
    expect(hybridSearch).toHaveBeenCalledTimes(1);
    expect(vi.mocked(hybridSearch).mock.calls[0][1]).toMatchObject({
      dense_index: 'dense_3',
      dense_vector: [1, 0, -0.3],
    });

    await select(user, 'Search by', 'Vector and text (BM25)');
    fireEvent.change(input, { target: { value: 'bad' } });
    await user.click(run);
    expect(await screen.findByText('Dense vector element 1 must be a finite number')).toBeInTheDocument();
    expect(hybridSearch).toHaveBeenCalledTimes(1);

    fireEvent.change(input, { target: { value: ' ' } });
    await user.click(run);
    expect(hybridSearch).toHaveBeenCalledTimes(2);
    expect(vi.mocked(hybridSearch).mock.calls[1][1]).toMatchObject({
      dense_index: null,
      dense_vector: null,
      sparse_index: 'bm25_idx',
      text_query: 'nvme latency',
    });
  });

  it('checks every multi-vector row against the selected dimensions', async () => {
    const user = userEvent.setup();
    renderWorkbench();
    await select(user, 'Search by', 'Multi-vector (ColBERT)');
    await select(user, 'Multi-vector index', /multi_3/);
    const input = screen.getByDisplayValue('[[0.1, 0.2], [0.3, 0.4]]');
    const run = screen.getByRole('button', { name: 'Search' });

    for (const [value, error] of [
      ['[[1, 2, 3], [4, 5]]', 'Multi-vector row 2 must contain exactly 3 numbers'],
      ['[[1, 2, 3], [4, "5", 6]]', 'Multi-vector row 2 must contain only finite vector elements'],
    ]) {
      fireEvent.change(input, { target: { value } });
      await user.click(run);
      expect(await screen.findByText(error)).toBeInTheDocument();
      expect(multiSearch).not.toHaveBeenCalled();
    }
    act(() => void setLocale('ko'));
    await user.click(run);
    expect(await screen.findByText('멀티 벡터의 2번째 행에는 유한한 숫자만 넣을 수 있습니다')).toBeInTheDocument();
    expect(multiSearch).not.toHaveBeenCalled();
    act(() => void setLocale('en'));

    fireEvent.change(input, { target: { value: '[[1, 0, -2], [3, 4, 5]]' } });
    await user.click(run);
    expect(multiSearch).toHaveBeenCalledTimes(1);
    expect(vi.mocked(multiSearch).mock.calls[0][1]).toMatchObject({
      index_name: 'multi_3',
      query_vectors: [[1, 0, -2], [3, 4, 5]],
    });
  });

  it('validates filter types and preserves keyword text rather than guessing its type', async () => {
    const user = userEvent.setup();
    renderWorkbench();
    const selectAttribute = (attribute: string, fieldType: string) =>
      select(user, 'Payload Attribute', `${attribute} (${fieldType})`);
    const valueInput = () => screen.getByPlaceholderText('acme / 100 / true');
    const run = screen.getByRole('button', { name: 'Search' });

    await select(user, 'Payload filter operator', 'Eq');
    await selectAttribute('price', 'Numeric');
    fireEvent.change(valueInput(), { target: { value: 'oops' } });
    await user.click(run);
    expect(await screen.findByText('Payload value must be a finite number')).toBeInTheDocument();
    expect(hybridSearch).not.toHaveBeenCalled();

    await select(user, 'Payload filter operator', 'Range');
    const min = screen.getByPlaceholderText('acme / 100 / true');
    const max = screen.getByPlaceholderText('500');
    fireEvent.change(min, { target: { value: 'bad' } });
    fireEvent.change(max, { target: { value: '20' } });
    await user.click(run);
    expect(await screen.findByText('Payload minimum must be a finite number')).toBeInTheDocument();
    expect(hybridSearch).not.toHaveBeenCalled();

    fireEvent.change(min, { target: { value: '' } });
    await user.click(run);
    expect(hybridSearch).toHaveBeenCalledTimes(1);
    expect(vi.mocked(hybridSearch).mock.calls[0][1]).toMatchObject({
      payload_filter: { Range: { attribute: 'price', min: null, max: 20 } },
    });

    await select(user, 'Payload filter operator', 'BoolEq');
    await selectAttribute('active', 'Bool');
    fireEvent.change(valueInput(), { target: { value: 'flase' } });
    await user.click(run);
    expect(await screen.findByText('Payload boolean must be true or false')).toBeInTheDocument();
    expect(hybridSearch).toHaveBeenCalledTimes(1);

    fireEvent.change(valueInput(), { target: { value: 'false' } });
    await user.click(run);
    expect(hybridSearch).toHaveBeenCalledTimes(2);
    expect(vi.mocked(hybridSearch).mock.calls[1][1]).toMatchObject({
      payload_filter: { BoolEq: { attribute: 'active', value: false } },
    });

    await select(user, 'Payload filter operator', 'Eq');
    await selectAttribute('tenant', 'Keyword');
    fireEvent.change(valueInput(), { target: { value: '0042' } });
    await user.click(run);
    expect(hybridSearch).toHaveBeenCalledTimes(3);
    expect(vi.mocked(hybridSearch).mock.calls[2][1]).toMatchObject({
      payload_filter: { Eq: { attribute: 'tenant', value: { Keyword: '0042' } } },
    });
  });
});
