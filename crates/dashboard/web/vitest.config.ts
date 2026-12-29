import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': new URL('./src', import.meta.url).pathname,
      'react-style-singleton': new URL('./src/lib/csp-style-singleton.ts', import.meta.url).pathname,
    },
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
