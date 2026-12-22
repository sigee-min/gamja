import fs from 'node:fs';
import path from 'node:path';
import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LoginBrandPanel } from '@/components/auth/LoginBrandPanel';
import { BootStatusCard } from '@/components/layout/BootStatusCard';
import { USER_PAGES } from '@/components/layout/consoleNav';
import { ConsoleShell } from '@/components/layout/ConsoleShell';
import { ADMIN_SESSION } from './fixtures';

const MOUNT = 'https://console.example.com/mount/';
const logos = () =>
  screen
    .getAllByAltText('Gamja')
    .map((img) => new URL(img.getAttribute('src')!, MOUNT).href.replace(MOUNT, ''));

describe('brand images load below the mount of the running console', () => {
  beforeEach(() => {
    vi.stubEnv('BASE_URL', './');
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it.each(['user.html', 'admin.html'])('%s links the favicon relative to its document', (entry) => {
    const html = fs.readFileSync(path.resolve(__dirname, '../..', entry), 'utf8');
    const href = new DOMParser()
      .parseFromString(html, 'text/html')
      .querySelector('link[rel="icon"]')!
      .getAttribute('href')!;
    expect(new URL(href, MOUNT).href).toBe(`${MOUNT}assets/favicon.svg`);
  });

  it('resolves the sign-in logo and the boot mark', () => {
    render(
      <>
        <LoginBrandPanel locale="en" />
        <BootStatusCard title="Connecting" />
      </>,
    );
    expect(logos()).toEqual(['assets/brand/logo-inverse.svg', 'assets/brand/mark.svg']);
  });

  it('resolves the shell logo and stays on the local mark when images fail', () => {
    render(
      <ConsoleShell
        session={ADMIN_SESSION}
        workspace="user"
        navItems={USER_PAGES}
        homePage="browser"
        activePage="browser"
        locale="en"
        onNavigate={vi.fn()}
        onLocaleChange={vi.fn()}
        onSignOut={vi.fn()}
        onOpenQuickOpen={vi.fn()}
      >
        <div />
      </ConsoleShell>,
    );
    expect(logos()).toEqual(['assets/brand/logo-inverse.svg']);
    for (let failure = 0; failure < 2; failure++) {
      fireEvent.error(screen.getByAltText('Gamja'));
      expect(logos()).toEqual(['assets/brand/mark-inverse.svg']);
    }
  });
});
