import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { DICT, t } from '@/lib/i18n';

const WEB_ROOT = path.resolve(__dirname, '../..');
const SRC_ROOT = path.resolve(WEB_ROOT, 'src');
const DIST_USER_HTML = path.resolve(WEB_ROOT, '../ui/dist-user/index.html');
const DIST_ADMIN_HTML = path.resolve(WEB_ROOT, '../ui/dist-admin/index.html');
const NOT_FOUND_HTML = path.resolve(WEB_ROOT, '../ui/not-found.html');

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (/\.(ts|tsx|css|html)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

describe('i18n parity & strict style gates', () => {
  it('maintains 1:1 EN and KO dictionary key parity with non-empty strings', () => {
    const enKeys = Object.keys(DICT.en).sort();
    const koKeys = Object.keys(DICT.ko).sort();
    expect(koKeys).toEqual(enKeys);

    for (const key of enKeys) {
      const enVal = DICT.en[key as keyof typeof DICT.en];
      const koVal = DICT.ko[key as keyof typeof DICT.ko];
      expect(enVal.trim().length, `empty EN key ${key}`).toBeGreaterThan(0);
      expect(koVal.trim().length, `empty KO key ${key}`).toBeGreaterThan(0);
    }

    expect(t('pagination.page_of', { page: 2, pages: 5 }, 'en')).toBe('Page 2 of 5');
    expect(t('pagination.page_of', { page: 2, pages: 5 }, 'ko')).toBe('2 / 5 페이지');
  });

  it('contains zero em-dashes, native <select>, inline style={{, or transition-all across src/', () => {
    const files = walkFiles(SRC_ROOT).filter((f) => !f.endsWith('gates.test.ts'));
    expect(files.length).toBeGreaterThan(20);

    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      const rel = path.relative(SRC_ROOT, file);
      expect(content.includes('\u2014'), `em-dash found in ${rel}`).toBe(false);
      expect(/<select\b/.test(content), `native <select found in ${rel}`).toBe(false);
      expect(content.includes('style={{'), `inline style={{ found in ${rel}`).toBe(false);
      expect(content.includes('transition-all'), `transition-all found in ${rel}`).toBe(false);
    }
  });
});

describe('Built bundle strict CSP gate', () => {
  for (const [label, htmlPath, assetPrefix] of [
    ['dist-user/index.html', DIST_USER_HTML, './assets'],
    ['dist-admin/index.html', DIST_ADMIN_HTML, '/console/assets'],
  ] as const) {
    it(`${label} has zero inline scripts/styles and references only its own assets`, () => {
      expect(fs.existsSync(htmlPath)).toBe(true);
      const html = fs.readFileSync(htmlPath, 'utf8');

      expect(/<style\b/i.test(html)).toBe(false);

      const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
      expect(scriptTags.map(([, attrs]) => /src="([^"]+)"/.exec(attrs)?.[1])).toEqual([
        `${assetPrefix}/console-theme.js`,
        `${assetPrefix}/console.js`,
      ]);
      for (const [, , body] of scriptTags) expect(body.trim()).toBe('');

      const cssLinks = [...html.matchAll(/<link\b[^>]*rel="stylesheet"[^>]*>/gi)];
      expect(cssLinks.length).toBe(1);
      expect(cssLinks[0][0]).toContain(`href="${assetPrefix}/console.css"`);
    });
  }

  it('ui/not-found.html references /console/assets/console.css with zero inline scripts/styles', () => {
    expect(fs.existsSync(NOT_FOUND_HTML)).toBe(true);
    const html = fs.readFileSync(NOT_FOUND_HTML, 'utf8');
    expect(/<style\b/i.test(html)).toBe(false);
    expect([...html.matchAll(/<script\b[\s\S]*?<\/script>/gi)].map(([tag]) => tag)).toEqual([
      '<script src="/console/assets/console-theme.js"></script>',
    ]);
    expect(html).toContain('href="/console/assets/console.css"');
  });
});
