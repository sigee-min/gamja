import type { Locale } from '../types';
import { adminOps } from './adminOps';
import { ai } from './ai';
import { automation } from './automation';
import { common } from './common';
import { data } from './data';
import { security } from './security';
import { storage } from './storage';

export type { Locale };

type BilingualEntry = readonly [en: string, ko: string];
type DomainCatalog = Record<string, BilingualEntry>;
type KeysOf<T> = T extends object ? keyof T : never;
type DuplicateKeys<
  T extends readonly DomainCatalog[],
  Seen extends PropertyKey = never,
> = T extends readonly [infer Head extends DomainCatalog, ...infer Tail extends readonly DomainCatalog[]]
  ? Extract<keyof Head, Seen> | DuplicateKeys<Tail, Seen | keyof Head>
  : never;
type UniqueCatalogs<T extends readonly DomainCatalog[]> = [DuplicateKeys<T>] extends [never]
  ? T
  : ['Duplicate translation keys across domain catalogs', DuplicateKeys<T>];

const CATALOGS = [common, adminOps, automation, data, security, ai, storage] as const;

export type TranslationKey = KeysOf<(typeof CATALOGS)[number]>;

function composeCatalogs<const T extends readonly DomainCatalog[]>(
  catalogs: UniqueCatalogs<T>,
): Readonly<Record<Locale, Readonly<Record<KeysOf<T[number]>, string>>>> {
  const en: Record<string, string> = {};
  const ko: Record<string, string> = {};
  for (const catalog of catalogs as readonly DomainCatalog[]) {
    for (const [key, pair] of Object.entries(catalog)) {
      if (Object.hasOwn(en, key)) {
        throw new Error(`Duplicate i18n key: ${key}`);
      }
      if (!pair?.[0]?.trim() || !pair?.[1]?.trim()) {
        throw new Error(`Missing translation for i18n key: ${key}`);
      }
      en[key] = pair[0];
      ko[key] = pair[1];
    }
  }
  return Object.freeze({ en: Object.freeze(en), ko: Object.freeze(ko) }) as Readonly<
    Record<Locale, Readonly<Record<KeysOf<T[number]>, string>>>
  >;
}

export const DICT = composeCatalogs(CATALOGS);

/** The languages of both consoles, each named in itself. */
export const LOCALES: ReadonlyArray<{ value: Locale; label: string }> = [
  { value: 'en', label: 'English' },
  { value: 'ko', label: '한국어' },
];

const STORAGE_KEY = 'gamja.locale';

function readInitialLocale(): Locale {
  try {
    const saved = typeof localStorage !== 'undefined' ? localStorage.getItem(STORAGE_KEY) : null;
    if (saved === 'ko' || saved === 'en') return saved;
  } catch {
    // Storage unavailable in restricted browser context.
  }
  return 'en';
}

let currentLocale: Locale = readInitialLocale();

/** Returns the active UI locale ('en' or 'ko'). */
export function getLocale(): Locale {
  return currentLocale;
}

/** Updates and persists the active UI locale and updates document.documentElement.lang. */
export function setLocale(next: Locale): Locale {
  currentLocale = next === 'ko' ? 'ko' : 'en';
  try {
    if (typeof localStorage !== 'undefined') localStorage.setItem(STORAGE_KEY, currentLocale);
  } catch {
    // Ignore storage errors.
  }
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = currentLocale;
  }
  return currentLocale;
}

/** Translates a dictionary key with optional placeholder interpolation or fallback string. */
export function t(
  key: TranslationKey | string,
  paramsOrFallback?: Record<string, string | number> | string,
  locale: Locale = currentLocale,
): string {
  const dict: Record<string, string> = DICT[locale];
  const enDict: Record<string, string> = DICT.en;
  const value =
    dict[key] ?? enDict[key] ?? (typeof paramsOrFallback === 'string' ? paramsOrFallback : key);

  if (paramsOrFallback && typeof paramsOrFallback === 'object') {
    // Match only the original template; callback results are inserted as literal text.
    return value.replace(/\{([^{}]+)\}/g, (placeholder, name: string) =>
      Object.prototype.propertyIsEnumerable.call(paramsOrFallback, name)
        ? String(paramsOrFallback[name])
        : placeholder,
    );
  }
  return value;
}
