import { resolve } from 'node:path';
import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { describe, expect, it } from 'vitest';
import {
  MISSING_VALUE,
  byteText,
  bytes,
  compact,
  duration,
  formatKeyScalar,
  formatTableKey,
  formatUnixUtc,
  formatUsageBytes,
  formatUsageCount,
  latency,
  number,
  percent,
  timeLabel,
  utcTimestamp,
} from '@/lib/format';
import { ageText } from '@/components/shared/state/loadErrorText';
import { DICT, setLocale, t } from '@/lib/i18n';
import { statusOf } from '@/lib/statusCatalog';
import { formatTableKey as reExportedVectorFormatTableKey } from '@/components/shared/vectorQuery';

const USER_TABLE_KEY_FORMAT = { separator: ' / ', fallbackToJson: true };

describe('lib/format.ts SSOT formatters', () => {
  const maxDateMs = 8_640_000_000_000_000;

  describe('formatUnixUtc & utcTimestamp', () => {
    it('formats unix timestamps in seconds without UTC suffix', () => {
      expect(formatUnixUtc(1_700_000_000)).toBe('2023-11-14 22:13:20');
      expect(formatUnixUtc(1)).toBe('1970-01-01 00:00:01');
    });

    it('returns MISSING_VALUE for invalid or non-positive unix timestamps', () => {
      expect(formatUnixUtc(0)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(-10)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(Number.NaN)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(Number.POSITIVE_INFINITY)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(null)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(undefined)).toBe(MISSING_VALUE);
    });

    it('formats millisecond timestamps with UTC suffix', () => {
      expect(utcTimestamp(1_700_000_000_000)).toBe('2023-11-14 22:13:20 UTC');
      expect(utcTimestamp(0)).toBe(MISSING_VALUE);
      expect(utcTimestamp(-1)).toBe(MISSING_VALUE);
      expect(utcTimestamp(Number.NaN)).toBe(MISSING_VALUE);
      expect(utcTimestamp(Number.POSITIVE_INFINITY)).toBe(MISSING_VALUE);
      expect(utcTimestamp(null)).toBe(MISSING_VALUE);
      expect(utcTimestamp(undefined)).toBe(MISSING_VALUE);
    });

    it('formats the last representable timestamps without truncating the expanded ISO year', () => {
      expect(utcTimestamp(maxDateMs - 1)).toBe('+275760-09-12 23:59:59 UTC');
      expect(utcTimestamp(maxDateMs)).toBe('+275760-09-13 00:00:00 UTC');
      expect(formatUnixUtc(maxDateMs / 1000 - 1)).toBe('+275760-09-12 23:59:59');
      expect(formatUnixUtc(maxDateMs / 1000)).toBe('+275760-09-13 00:00:00');
    });

    it('returns MISSING_VALUE for finite overflow, including after seconds conversion', () => {
      expect(utcTimestamp(maxDateMs + 1)).toBe(MISSING_VALUE);
      expect(utcTimestamp(Number.MAX_VALUE)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(maxDateMs / 1000 + 1)).toBe(MISSING_VALUE);
      expect(formatUnixUtc(Number.MAX_VALUE)).toBe(MISSING_VALUE);
    });
  });

  describe('timeLabel', () => {
    it('returns MISSING_VALUE for invalid dates at either end of the range', () => {
      for (const ms of [
        -maxDateMs - 1,
        maxDateMs + 1,
        Number.NaN,
        Number.NEGATIVE_INFINITY,
        Number.POSITIVE_INFINITY,
      ]) {
        expect(timeLabel(ms)).toBe(MISSING_VALUE);
      }
    });

    it('preserves local time labels for valid dates, including the epoch and both endpoints', () => {
      for (const ms of [-maxDateMs, 0, maxDateMs]) {
        expect(timeLabel(ms)).toMatch(/^\d{2}:\d{2}$/);
      }
    });
  });

  describe('formatKeyScalar & formatTableKey', () => {
    it('formats primitive, DynamoDB/Gamja typed scalar wrappers, and binary payloads', () => {
      expect(formatKeyScalar('doc#1')).toBe('doc#1');
      expect(formatKeyScalar(42)).toBe('42');
      expect(formatKeyScalar(null)).toBe('');
      expect(formatKeyScalar(undefined)).toBe('');
      expect(formatKeyScalar({ String: 'alpha' })).toBe('alpha');
      expect(formatKeyScalar({ Number: 99 })).toBe('99');
      expect(formatKeyScalar({ S: 'beta' })).toBe('beta');
      expect(formatKeyScalar({ N: '123' })).toBe('123');
      expect(formatKeyScalar({ Binary: [1, 2, 3, 4] })).toBe('0x4B');
      expect(formatKeyScalar({ Binary: 'invalid' })).toBe('0x0B');
      expect(formatKeyScalar({ custom: true })).toBe('{"custom":true}');
    });

    it('formats partition and sort keys with default or custom separator', () => {
      expect(formatTableKey(undefined)).toBe(MISSING_VALUE);
      expect(formatTableKey(null)).toBe(MISSING_VALUE);
      expect(formatTableKey({ pk: 'doc#1' })).toBe('doc#1');
      expect(formatTableKey({ partition_key: { S: 'user#7' } })).toBe('user#7');
      expect(formatTableKey({ pk: { String: 'doc#1' }, sk: { Number: 2 } })).toBe('doc#1 · 2');
      expect(formatTableKey({ partition_key: 'a', sort_key: 'b' }, USER_TABLE_KEY_FORMAT)).toBe(
        'a / b',
      );
      expect(formatTableKey({ pk: 'doc#1', sk: 0 }, { separator: ' / ' })).toBe('doc#1 / 0');
    });

    it('respects emptyFallback and fallbackToJson for custom-named table keys', () => {
      const customKey = { tenant_id: { S: 't1' } };
      expect(formatTableKey(customKey)).toBe(MISSING_VALUE);
      expect(formatTableKey(customKey, { emptyFallback: 'none' })).toBe('none');
      expect(formatTableKey(customKey, { fallbackToJson: true })).toBe(JSON.stringify(customKey));
      expect(formatTableKey(customKey, USER_TABLE_KEY_FORMAT)).toBe(JSON.stringify(customKey));
    });

    it('never omits custom-named key parts when formatTableKey receives mixed-name objects without a schema', () => {
      const pkCustomSk = { pk: 'doc#1', version: 'v2' };
      const customPkSk = { tenant_id: 'acme', sk: 'item#1' };
      const duplicatePkAliases = { pk: 'a', partition_key: 'b' };
      const skOnly = { sk: 'item#1' };

      expect(formatTableKey(pkCustomSk)).toBe(MISSING_VALUE);
      expect(formatTableKey(customPkSk)).toBe(MISSING_VALUE);
      expect(formatTableKey(duplicatePkAliases)).toBe(MISSING_VALUE);
      expect(formatTableKey(skOnly)).toBe(MISSING_VALUE);

      expect(formatTableKey(pkCustomSk, USER_TABLE_KEY_FORMAT)).toBe(JSON.stringify(pkCustomSk));
      expect(formatTableKey(customPkSk, USER_TABLE_KEY_FORMAT)).toBe(JSON.stringify(customPkSk));
      expect(formatTableKey(duplicatePkAliases, USER_TABLE_KEY_FORMAT)).toBe(
        JSON.stringify(duplicatePkAliases),
      );
      expect(formatTableKey(skOnly, USER_TABLE_KEY_FORMAT)).toBe(JSON.stringify(skOnly));
      expect(formatTableKey({ pk: 'doc#1', sk: null }, USER_TABLE_KEY_FORMAT)).toBe('doc#1');
      expect(formatTableKey({ partition_key: '' }, USER_TABLE_KEY_FORMAT)).toBe('""');
      expect(formatTableKey({ pk: 'a · b', sk: 'c' })).toBe('"a · b" · c');
    });

    it('re-exports the same SSOT formatTableKey reference in vectorQuery', () => {
      expect(reExportedVectorFormatTableKey).toBe(formatTableKey);
    });
  });

  describe('numeric, usage, and status formatters', () => {
    it('formats bytes, usage, percentages, compact numbers, durations, and status badges', () => {
      expect(byteText(1024)).toBe('1.0 KiB');
      expect(byteText(1000, true)).toBe('1.0 KB');
      expect(byteText(-1)).toBe(MISSING_VALUE);
      expect(formatUsageBytes(2048, true)).toBe('>= 2.0 KiB');
      expect(formatUsageCount(1500, true)).toBe('>= 1,500');
      expect(percent(25, 100)).toBe(25);
      expect(percent(150, 100)).toBe(100);
      expect(percent(5, 0)).toBe(0);
      expect(compact(1_500_000)).toBe('1.5m');
      expect(compact(2_500)).toBe('2.5k');
      expect(duration(45)).toBe('45s');
      expect(duration(3_660)).toBe('1h 1m');
      expect(statusOf('ready').en).toBe('Ready');
      expect(statusOf('ready').tone).toBe('success');
      expect(statusOf('fenced').tone).toBe('danger');
      expect(statusOf('degraded').tone).toBe('warn');
      expect(statusOf(null).tone).toBe('idle');
    });

    it('handles number() and latency() precision and non-finite edge cases', () => {
      expect(number(null)).toBe(MISSING_VALUE);
      expect(number(undefined)).toBe(MISSING_VALUE);
      expect(number(Number.NaN)).toBe(MISSING_VALUE);
      expect(number(Number.POSITIVE_INFINITY)).toBe(MISSING_VALUE);
      expect(number(12345.678, 2)).toBe('12,345.68');
      expect(number(0, 1)).toBe('0.0');

      expect(latency(null)).toBe(MISSING_VALUE);
      expect(latency(Number.NaN)).toBe(MISSING_VALUE);
      expect(latency(0.456)).toBe('0.46');
      expect(latency(9.99)).toBe('9.99');
      expect(latency(10)).toBe('10.0');
      expect(latency(125.67)).toBe('125.7');
    });

    it('scales bytes() across binary and decimal units up to PiB/PB', () => {
      expect(bytes(0)).toEqual({ value: '0', unit: 'B' });
      expect(bytes(512)).toEqual({ value: '512', unit: 'B' });
      expect(bytes(1536)).toEqual({ value: '1.50', unit: 'KiB' });
      expect(bytes(10 * 1024)).toEqual({ value: '10.0', unit: 'KiB' });
      expect(bytes(120 * 1024)).toEqual({ value: '120', unit: 'KiB' });
      expect(bytes(1024 ** 5)).toEqual({ value: '1.0', unit: 'PiB' });
      expect(bytes(1000 ** 5, true)).toEqual({ value: '1.0', unit: 'PB' });
      expect(bytes(Number.NaN)).toEqual({ value: MISSING_VALUE, unit: '' });
      expect(bytes(null)).toEqual({ value: MISSING_VALUE, unit: '' });
      expect(byteText(undefined)).toBe(MISSING_VALUE);
    });

    it('formats duration() boundaries across seconds, minutes, hours, and days', () => {
      expect(duration(0)).toBe('0s');
      expect(duration(59.9)).toBe('59s');
      expect(duration(60)).toBe('1m');
      expect(duration(3599)).toBe('59m');
      expect(duration(3600)).toBe('1h 0m');
      expect(duration(86399)).toBe('23h 59m');
      expect(duration(86400)).toBe('1d 0h');
      expect(duration(90000)).toBe('1d 1h');
    });

    it('handles compact(), percent(), timeLabel(), and usage formatter boundaries', () => {
      expect(compact(null)).toBe(MISSING_VALUE);
      expect(compact(Number.NaN)).toBe(MISSING_VALUE);
      expect(compact(0)).toBe('0');
      expect(compact(999)).toBe('999');
      expect(compact(1000)).toBe('1.0k');
      expect(compact(9999)).toBe('10.0k');
      expect(compact(10000)).toBe('10k');
      expect(compact(1_000_000)).toBe('1.0m');

      expect(percent(-5, 100)).toBe(0);
      expect(percent(null, 100)).toBe(0);
      expect(percent(10, -5)).toBe(0);
      expect(percent(10, Number.POSITIVE_INFINITY)).toBe(0);

      expect(formatUsageBytes(-1)).toBe(MISSING_VALUE);
      expect(formatUsageBytes(null)).toBe(MISSING_VALUE);
      expect(formatUsageBytes(null, true)).toBe(MISSING_VALUE);
      expect(formatUsageBytes(0, true)).toBe('>= 0 B');
      expect(formatUsageBytes(1024, false)).toBe('1.0 KiB');
      expect(formatUsageCount(-1)).toBe(MISSING_VALUE);
      expect(formatUsageCount(null, true)).toBe(MISSING_VALUE);
      expect(formatUsageCount(undefined)).toBe(MISSING_VALUE);
      expect(formatUsageCount(undefined, true)).toBe(MISSING_VALUE);
      expect(formatUsageCount(0, false)).toBe('0');
      expect(formatUsageCount(0, true)).toBe('>= 0');
      expect(formatUsageCount(42, false)).toBe('42');

      expect(timeLabel(1_700_000_000_000)).toMatch(/^\d{2}:\d{2}$/);
    });

    it('maps all statusOf() words and tones including fallbacks', () => {
      expect(statusOf(null).en).toBe('Unknown');
      expect(statusOf('').en).toBe('Unknown');
      expect(statusOf('sub_quorum_fail_closed').en).toBe('Sub-quorum fail-closed');

      for (const state of ['failed', 'unreachable', 'pin_expired', 'tampered', 'error']) {
        expect(statusOf(state).tone).toBe('danger');
      }
      for (const state of ['draining', 'cordoned', 'maintenance', 'pin_warning', 'pending']) {
        expect(statusOf(state).tone).toBe('warn');
      }
      for (const state of ['unavailable', 'disabled', 'not_supported', 'manual', 'unknown']) {
        expect(statusOf(state).tone).toBe('idle');
      }
      for (const state of ['active', 'online', 'verified', 'ok']) {
        expect(statusOf(state).tone).toBe('success');
      }
      expect(statusOf('running').tone).toBe('neutral');
      for (const state of ['custom_phase', 'constructor', 'toString', '__proto__']) {
        expect(statusOf(state)).toMatchObject({ en: state, tone: 'neutral' });
      }
    });
  });
});

it.each([
  [47 * 3600 + 59 * 60, '47 h ago', '47시간 전'],
  [48 * 3600, '2 days ago', '2일 전'],
  [944 * 3600, '39 days ago', '39일 전'],
])('says how long ago %i seconds are, in days from two days on', (seconds, en, ko) => {
  setLocale('ko');
  expect(ageText(0, seconds * 1000)).toBe(ko);
  setLocale('en');
  expect(ageText(0, seconds * 1000)).toBe(en);
});

describe('lib/i18n translation interpolation', () => {
  it('preserves literal replacement patterns, braces, and Unicode in object destinations', () => {
    const dest = "bucket/$$/$&/$`/$'/$1/$<name>/{dest}/{other}/한글";

    expect(t('state.denied', { subject: dest }, 'en')).toBe(`No access to ${dest}`);
    expect(t('state.denied', { subject: dest }, 'ko')).toBe(`${dest}에 접근할 수 없습니다`);
  });

  it('interpolates independent placeholders only from the original template in either parameter order', () => {
    const subject = 'old/{age}';
    const age = 'new/{subject}';

    for (const params of [
      { subject, age },
      { age, subject },
    ]) {
      expect(t('state.stale', params, 'en')).toBe(`${subject} could not be refreshed. Showing data from ${age}.`);
    }
  });

  it('handles repeated, missing, empty, numeric, unused, and inherited parameters', () => {
    const template = '{name} / {name} / {count} / {empty} / {missing} / {toString}';
    const params = { name: '$& {count}', count: 0, empty: '', unused: 'ignored' };

    expect(t(template, params, 'en')).toBe(
      '$& {count} / $& {count} / 0 /  / {missing} / {toString}',
    );
    expect(t(template, undefined, 'en')).toBe(template);
    expect(t('missing.translation.key', template, 'ko')).toBe(template);
  });

  it('maintains dictionary key and placeholder parity between locales', () => {
    const signatures = (dict: Record<string, string>) =>
      Object.fromEntries(
        Object.entries(dict).map(([key, value]) => [
          key,
          [...new Set(value.match(/\{[^{}]+\}/g) ?? [])].sort(),
        ]),
      );

    expect(signatures(DICT.ko)).toEqual(signatures(DICT.en));
  });

  it('has a text in both languages for every key in the code of both consoles', () => {
    const web = resolve(__dirname, '../..');
    const api = new API({ cwd: web });
    const project = api.createSnapshot({ openProjects: [`${web}/tsconfig.json`] }).getProjects()[0]!;
    const { checker, program } = project;
    const entries = Object.keys(DICT.en);
    const domains = new Set(entries.map((key) => key.split('.')[0]));
    const isKey = (text: string) => /^\w+\.[\w.]*$/.test(text) && domains.has(text.split('.')[0]);
    const notKeys = new Set([
      // A host and an event name.
      'registry.local',
      'registry.image.pushed',
      // Values that the code excludes before it asks: healthy nodes, an average, a shared heading.
      'opsView.issue.state.active',
      'opsView.issue.state.active_detail',
      'opsView.room.saving_nodes',
      'credentials.col_action',
    ]);

    const typed = (node: ts.Node) => {
      const type = checker.getTypeAtLocation(node)!;
      return (type.isUnionType() ? type.getTypes() : [type]).flatMap((member) =>
        member.isStringLiteralType() ? [member.value] : [],
      );
    };
    /** The values of a plain string: the list it runs over, or what its file sets it to. */
    const written = (node: ts.Node) => {
      const name = ts.isPropertyAccessExpression(node) ? node.name : node;
      if (!ts.isIdentifier(name)) return [];
      const declared = checker.getSymbolAtLocation(name)?.declarations[0]?.resolve(project);
      const call = declared?.parent.parent;
      if (call && ts.isCallExpression(call) && ts.isPropertyAccessExpression(call.expression)) {
        const list = call.expression.expression;
        if (ts.isArrayLiteralExpression(list)) return list.elements.flatMap(typed);
        const of = ts.isCallExpression(list) && checker.getTypeAtLocation(list.arguments[0]!);
        return of ? checker.getPropertiesOfType(of).map((property) => property.name) : [];
      }
      if (!declared || !(ts.isPropertyAssignment(declared) || ts.isVariableDeclaration(declared))) return [];
      const set = new RegExp(`\\b${name.getText()}(?::| =) '(\\w+)'`, 'g');
      return [...node.getSourceFile().text.matchAll(set)].map((match) => match[1]!);
    };
    const built = ({ head, templateSpans }: ts.TemplateExpression) =>
      templateSpans.reduce(
        (starts, { expression, literal }) => {
          const known = typed(expression);
          const values = known.length > 0 ? known : written(expression);
          return starts.flatMap((start) => values.map((value) => start + value + literal.text));
        },
        [head.text],
      );

    const checked = new Set<string>();
    const missing = new Set<string>();
    for (const file of program.getSourceFileNames()) {
      if (!file.startsWith(`${web}/src/`) || /\/(__tests__|i18n)\//.test(file)) continue;
      const source = program.getSourceFile(file)!;
      const visit = (node: ts.Node) => {
        let keys: string[] = [];
        if (ts.isCallExpression(node) && node.expression.getText() === 't') keys = typed(node.arguments[0]!);
        else if (ts.isStringLiteral(node)) keys = [node.text].filter(isKey);
        else if (ts.isTemplateExpression(node)) {
          keys = built(node).filter(isKey);
          // Only the server knows the rest of this key: `t` falls back to the word it sent.
          if (keys.length === 0 && isKey(node.head.text)) {
            const family = entries.filter((key) => key.startsWith(node.head.text));
            const [, word] = ts.isCallExpression(node.parent) ? node.parent.arguments : [];
            keys = word && !ts.isObjectLiteralExpression(word) && family.length ? family : [node.getText()];
          }
        }
        for (const key of keys.filter((text) => !notKeys.has(text))) {
          checked.add(key);
          const texts = [DICT.en, DICT.ko].map((dict: Record<string, string>) => dict[key]?.trim());
          const { line } = source.getLineAndCharacterOfPosition(node.getStart());
          if (!texts.every(Boolean)) missing.add(`${key} (${file.slice(web.length + 1)}:${line + 1})`);
        }
        node.forEachChild(visit);
      };
      visit(source);
    }
    api.close();
    expect([...missing]).toEqual([]);
    expect(checked.size).toBeGreaterThan(1000);
  }, 30_000);
});
