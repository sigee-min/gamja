import { cn } from '@/lib/utils';

/**
 * The Gamja potato mark as inline SVG (same geometry as `ui/brand/mark.svg`). The body is
 * one even-odd path, so the three eyes are cut out and show whatever is behind the mark.
 * With `liveEyes`, an overlay lights the eyes in turn, the way replicas acknowledge a write.
 */
const BODY =
  'M26.2 3.6C33.1 5.3 37.8 12.5 36.2 19.4C35.3 23.5 32.3 26.1 30.2 30.1C27.7 35.1 24.2 39.8 18.5 40.1C11.1 40.6 4.2 35.1 3.7 28C3.3 22 6.1 17.3 10.3 13.6C15.2 9.2 18.9 1.7 26.2 3.6Z';
const EYES = [
  'M25.6 13.6C25.2 13.1 25.3 12.3 25.9 11.9C26.5 11.4 27.3 11.4 27.7 11.9C28.2 12.4 28 13.2 27.4 13.7C26.8 14.2 26 14.1 25.6 13.6Z',
  'M13 21.2C12.5 20.8 12.4 20 12.9 19.3C13.4 18.7 14.2 18.5 14.7 18.9C15.3 19.3 15.3 20.2 14.8 20.8C14.3 21.4 13.6 21.6 13 21.2Z',
  'M21.1 30.9C20.4 30.5 20.2 29.6 20.7 28.8C21.1 28.1 22 27.9 22.7 28.3C23.4 28.7 23.6 29.6 23.1 30.4C22.7 31.1 21.8 31.4 21.1 30.9Z',
];
const EYE_DELAYS = ['[animation-delay:0ms]', '[animation-delay:450ms]', '[animation-delay:900ms]'];

export interface GamjaMarkProps {
  className?: string;
  /** Light the eyes one after another on a slow loop. */
  liveEyes?: boolean;
  /** Fill class for the lit eyes, e.g. `fill-ink`. */
  eyeClassName?: string;
}

export function GamjaMark({ className, liveEyes = false, eyeClassName }: GamjaMarkProps) {
  return (
    <svg viewBox="0 0 40 44" aria-hidden className={cn('fill-current', className)}>
      <path fillRule="evenodd" d={[BODY, ...EYES].join('')} />
      {liveEyes &&
        EYES.map((d, i) => (
          <path key={d} d={d} className={cn('brand-eye', EYE_DELAYS[i], eyeClassName)} />
        ))}
    </svg>
  );
}
