import { getLocale } from '@/lib/i18n';

/** Local date and time to the second, written in the language of the console. */
export function localTime(ms: number): string {
  return new Date(ms).toLocaleString(getLocale() === 'ko' ? 'ko-KR' : 'en-US', {
    dateStyle: 'medium',
    timeStyle: 'medium',
  });
}
