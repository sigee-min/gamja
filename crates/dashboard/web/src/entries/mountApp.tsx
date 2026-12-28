import { type ComponentType, StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { MotionRoot } from '@/components/ui/motion';
import { getLocale } from '@/lib/i18n';
import '../styles/globals.css';

export function mountConsoleApp(App: ComponentType): void {
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = getLocale();
  }

  const rootEl = document.getElementById('root');
  if (rootEl) {
    createRoot(rootEl).render(
      <StrictMode>
        <MotionRoot>
          <App />
        </MotionRoot>
      </StrictMode>,
    );
  }
}
