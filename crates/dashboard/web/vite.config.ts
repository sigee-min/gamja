import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { type Connect, defineConfig, type Plugin, type ResolvedConfig } from 'vite';

const ROOT_DIR = fileURLToPath(new URL('.', import.meta.url));

export function resolveWebPath(...segments: string[]): string {
  return resolve(ROOT_DIR, ...segments);
}

export const WEB_ALIASES = {
  '@': resolveWebPath('src'),
  'react-style-singleton': resolveWebPath('src/lib/csp-style-singleton.ts'),
};

type ConsoleAppTarget = 'user' | 'admin';

function resolveAppTarget(): ConsoleAppTarget {
  const raw = process.env.GAMJA_CONSOLE_APP?.trim().toLowerCase();
  if (raw === 'user') return 'user';
  if (raw === 'admin' || !raw) return 'admin';
  throw new Error(`Invalid GAMJA_CONSOLE_APP="${raw}". Expected "user" or "admin".`);
}

/**
 * Static console assets the Rust server embeds from `../ui` (crates/dashboard/src/assets).
 * The dev server mirrors the same routes so `vite` shows the icon; builds are untouched.
 */
const UI_STATIC_ASSETS: Record<string, string> = {
  '/console/assets/favicon.svg': 'favicon.svg',
};

function serveUiStaticAssets(entryHtml: string): Plugin {
  return {
    name: 'gamja-ui-static-assets',
    apply: 'serve',
    configureServer(server) {
      // The web package ships without @types/node, so connect's request/response types are
      // empty here; describe the two members this handler uses and adapt at the boundary.
      type DevRequest = { url?: string };
      type DevResponse = { setHeader(name: string, value: string): void; end(body: string): void };
      const handler = (req: DevRequest, res: DevResponse, next: () => void) => {
        const cleanUrl = (req.url ?? '').split('?')[0];
        if (cleanUrl === '/console/' || cleanUrl === '/console/index.html') {
          req.url = `/console/${entryHtml}`;
          return next();
        }
        const file = UI_STATIC_ASSETS[cleanUrl.replace(server.config.base, '/console/')];
        if (!file) return next();
        res.setHeader('content-type', 'image/svg+xml');
        res.end(readFileSync(resolveWebPath('../ui', file), 'utf8'));
      };
      server.middlewares.use(handler as unknown as Connect.NextHandleFunction);
    },
  };
}

/**
 * Emits `user.html` / `admin.html` as `index.html` inside `../ui/dist-user/` or `../ui/dist-admin/`
 * so the Rust server always serves `index.html` at `/console/`.
 */
function renameHtmlToIndex(sourceHtml: string): Plugin {
  return {
    name: 'gamja-rename-html-to-index',
    apply: 'build',
    enforce: 'post',
    generateBundle(_options, bundle) {
      const htmlAsset = bundle[sourceHtml];
      if (htmlAsset && htmlAsset.type === 'asset') {
        delete bundle[sourceHtml];
        this.emitFile({ type: 'asset', fileName: 'index.html', source: htmlAsset.source });
      }
    },
  };
}

/**
 * Loads `src/theme-init.ts` as a blocking external script, so a stored theme is set before
 * first paint without an inline script (CSP `script-src 'self'`).
 */
function themeInitScript(): Plugin {
  const fileName = 'assets/console-theme.js';
  let config: ResolvedConfig;
  return {
    name: 'gamja-theme-init',
    configResolved(resolved) {
      config = resolved;
    },
    buildStart() {
      if (config.command === 'build') {
        this.emitFile({ type: 'chunk', id: resolveWebPath('src/theme-init.ts'), fileName });
      }
    },
    transformIndexHtml: () => [
      {
        tag: 'script',
        attrs:
          config.command === 'build'
            ? { src: `${config.base}${fileName}` }
            : { type: 'module', src: `${config.base}src/theme-init.ts` },
        injectTo: 'head-prepend',
      },
    ],
  };
}

export default defineConfig(() => {
  const target = resolveAppTarget();
  const entryHtml = target === 'user' ? 'user.html' : 'admin.html';
  const outDir = target === 'user' ? '../ui/dist-user' : '../ui/dist-admin';

  return {
    // User bundle uses relative asset paths so the same artifact serves cleanly
    // both at `/console/user/` (Phase 1 combined console) and `/console/` (Phase 2 standalone).
    base: target === 'user' ? './' : '/console/',
    plugins: [
      react(),
      tailwindcss(),
      themeInitScript(),
      serveUiStaticAssets(entryHtml),
      renameHtmlToIndex(entryHtml),
    ],
    resolve: {
      alias: WEB_ALIASES,
    },
    build: {
      outDir,
      emptyOutDir: true,
      cssCodeSplit: false,
      rollupOptions: {
        input: resolveWebPath(entryHtml),
        output: {
          entryFileNames: 'assets/console.js',
          chunkFileNames: 'assets/console-[name].js',
          assetFileNames: (assetInfo) => {
            const isCss = assetInfo.names?.some((n) => n.endsWith('.css'));
            return isCss ? 'assets/console.css' : 'assets/[name][extname]';
          },
        },
      },
    },
  };
});
