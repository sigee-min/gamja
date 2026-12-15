import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ConsoleSidebar, type ConsoleSidebarProps } from '@/components/layout/ConsoleSidebar';
import { ADMIN_PAGES, USER_PAGES } from '@/components/layout/consoleNav';
import { ADMIN_SESSION } from './fixtures';

function renderSidebar(overrides: Partial<ConsoleSidebarProps> = {}) {
  const props: ConsoleSidebarProps = {
    session: ADMIN_SESSION,
    workspace: 'admin',
    navItems: ADMIN_PAGES,
    homePage: 'overview',
    activePage: 'overview',
    locale: 'en',
    brandSrc: '/brand.svg',
    onBrandError: vi.fn(),
    onNavigate: vi.fn(),
    onWorkspaceChange: vi.fn(),
    onLocaleChange: vi.fn(),
    onSignOut: vi.fn(),
    ...overrides,
  };
  render(<ConsoleSidebar {...props} />);
  return props;
}

describe('ConsoleSidebar', () => {
  it('switches workspace from the account menu and shows the current space', async () => {
    const user = userEvent.setup();
    const props = renderSidebar();
    expect(screen.queryByRole('radiogroup')).not.toBeInTheDocument();
    expect(screen.getByText('Admin console')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Account menu' }));
    expect(await screen.findByRole('menuitemradio', { name: 'Admin console' })).toHaveAttribute('aria-checked', 'true');
    await user.click(screen.getByRole('menuitemradio', { name: 'Admin console' }));
    expect(props.onWorkspaceChange).not.toHaveBeenCalled();

    await user.click(screen.getByRole('button', { name: 'Account menu' }));
    await user.click(await screen.findByRole('menuitemradio', { name: 'User space' }));
    expect(props.onWorkspaceChange).toHaveBeenCalledWith('user');
  });

  it('offers no workspace choice to non-admins', async () => {
    const user = userEvent.setup();
    renderSidebar({
      session: { ...ADMIN_SESSION, is_admin: false },
      workspace: 'user',
      navItems: USER_PAGES,
      homePage: 'browser',
      activePage: 'browser',
    });
    await user.click(screen.getByRole('button', { name: 'Account menu' }));
    expect(await screen.findByRole('menuitem', { name: 'Sign out' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitemradio', { name: 'Admin console' })).not.toBeInTheDocument();
    expect(screen.queryByRole('menuitemradio', { name: 'User space' })).not.toBeInTheDocument();
  });

  it('changes language and signs out from the account menu', async () => {
    const user = userEvent.setup();
    const props = renderSidebar();

    await user.click(screen.getByRole('button', { name: 'Account menu' }));
    await user.click(await screen.findByRole('menuitemradio', { name: '한국어' }));
    expect(props.onLocaleChange).toHaveBeenCalledWith('ko');

    await user.click(screen.getByRole('button', { name: 'Account menu' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
    expect(props.onSignOut).toHaveBeenCalledOnce();
  });
});
