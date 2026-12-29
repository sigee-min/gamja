import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';
import { WEB_ALIASES } from './vite.config.ts';

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: WEB_ALIASES,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/__tests__/setup.ts'],
    deps: {
      optimizer: {
        client: {
          enabled: true,
          include: ['@radix-ui/react-select', 'react-remove-scroll', 'react-remove-scroll-bar'],
        },
      },
    },
  },
});
