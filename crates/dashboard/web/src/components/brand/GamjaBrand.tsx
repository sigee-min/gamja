import { cn } from '@/lib/utils';

/**
 * The Gamja mark as inline SVG (same geometry as `ui/brand/mark.svg`), so it takes the
 * text color of either theme. The three eyes are cut out of one even-odd path.
 */
const MARK =
  'M26.2 3.6C33.1 5.3 37.8 12.5 36.2 19.4C35.3 23.5 32.3 26.1 30.2 30.1C27.7 35.1 24.2 39.8 18.5 40.1C11.1 40.6 4.2 35.1 3.7 28C3.3 22 6.1 17.3 10.3 13.6C15.2 9.2 18.9 1.7 26.2 3.6Z' +
  'M25.6 13.6C25.2 13.1 25.3 12.3 25.9 11.9C26.5 11.4 27.3 11.4 27.7 11.9C28.2 12.4 28 13.2 27.4 13.7C26.8 14.2 26 14.1 25.6 13.6Z' +
  'M13 21.2C12.5 20.8 12.4 20 12.9 19.3C13.4 18.7 14.2 18.5 14.7 18.9C15.3 19.3 15.3 20.2 14.8 20.8C14.3 21.4 13.6 21.6 13 21.2Z' +
  'M21.1 30.9C20.4 30.5 20.2 29.6 20.7 28.8C21.1 28.1 22 27.9 22.7 28.3C23.4 28.7 23.6 29.6 23.1 30.4C22.7 31.1 21.8 31.4 21.1 30.9Z';

/** The small mark next to the name. */
export function GamjaBrand({ className }: { className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-2 text-base font-semibold', className)}>
      <svg viewBox="0 0 40 44" aria-hidden className="h-6 w-auto fill-current">
        <path fillRule="evenodd" d={MARK} />
      </svg>
      Gamja
    </span>
  );
}
