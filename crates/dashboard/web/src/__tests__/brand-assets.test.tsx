import fs from 'node:fs';
import path from 'node:path';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { USER_PAGES } from '@/components/layout/consoleNav';
import { ConsoleShell } from '@/components/layout/ConsoleShell';
import { ADMIN_SESSION } from './fixtures';

const MOUNT = 'https://console.example.com/mount/';

describe('brand images load below the mount of the running console', () => {
  it.each(['user.html', 'admin.html'])('%s links the favicon relative to its document', (entry) => {
    const html = fs.readFileSync(path.resolve(__dirname, '../..', entry), 'utf8');
    const href = new DOMParser()
      .parseFromString(html, 'text/html')
      .querySelector('link[rel="icon"]')!
      .getAttribute('href')!;
    expect(new URL(href, MOUNT).href).toBe(`${MOUNT}assets/favicon.svg`);
  });

  it('shows the mark and the name in the shell without an image request', () => {
    render(
      <ConsoleShell
        session={ADMIN_SESSION}
        workspace="user"
        pages={USER_PAGES}
        hrefFor={(page) => `#/${page}`}
        activePage="browser"
        locale="en"
        onLocaleChange={vi.fn()}
        onSignOut={vi.fn()}
        onOpenPage={vi.fn()}
        quickOpenCommands={() => []}
      >
        <div />
      </ConsoleShell>,
    );
    expect(screen.getAllByRole('link', { name: 'Gamja home' })[0]).toHaveTextContent('Gamja');
    expect(document.images).toHaveLength(0);
  });
});
