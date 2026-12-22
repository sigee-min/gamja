import { GamjaMark } from '@/components/brand/GamjaMark';
import { brandAsset } from '@/lib/brandAssets';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';

const RIPPLE_DELAYS = ['[animation-delay:0s]', '[animation-delay:1.6s]', '[animation-delay:3.2s]'];

/**
 * Wide-screen brand side of the sign-in page: the inverse logotype, the potato mark floating
 * over slow replication ripples, and a one-line statement. Decorative; the form works
 * without it and it is hidden below `lg`.
 */
export function LoginBrandPanel({ locale }: { locale: Locale }) {
  return (
    <aside className="login-brand relative m-3 hidden overflow-hidden rounded-3xl bg-rail p-8 text-rail-ink lg:flex lg:flex-col">
      <img
        src={brandAsset('logo-inverse.svg')}
        alt="Gamja"
        className="login-enter relative h-7 w-fit"
      />

      <div className="relative grid flex-1 place-items-center">
        {RIPPLE_DELAYS.map((delay) => (
          <span
            key={delay}
            aria-hidden
            className={`brand-ripple absolute h-52 w-52 rounded-full border border-rail-border ${delay}`}
          />
        ))}
        <div className="brand-pop">
          <div className="brand-float">
            <GamjaMark liveEyes eyeClassName="fill-rail-muted" className="h-28 w-auto text-rail-ink drop-shadow-2xl" />
          </div>
        </div>
      </div>

      <p className="login-enter relative text-lg leading-snug font-semibold tracking-tight [animation-delay:360ms]">
        {t('login.brand_headline', undefined, locale)}
      </p>
    </aside>
  );
}
