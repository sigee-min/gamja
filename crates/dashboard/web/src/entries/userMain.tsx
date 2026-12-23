import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { UserApp } from '@/apps/UserApp';
import { MotionRoot } from '@/components/ui/motion';
import { getLocale } from '@/lib/i18n';
import '../styles/globals.css';

if (typeof document !== 'undefined' && document.documentElement) {
  document.documentElement.lang = getLocale();
}

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <MotionRoot>
        <UserApp />
      </MotionRoot>
    </StrictMode>,
  );
}
