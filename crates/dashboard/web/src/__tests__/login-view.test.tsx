import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LoginView } from '@/components/auth/LoginView';
import { NotificationProvider } from '@/components/shared/notifications';
import { setTheme } from '@/components/layout/theme';
import type { AuthStatus } from '@/lib/types';

function status(overrides: Partial<AuthStatus>): AuthStatus {
  return {
    rbac_configured: false,
    rbac_scopes: [],
    rbac_revision: null,
    oidc_configured: false,
    oidc_issuer: null,
    saml_configured: false,
    saml_label: null,
    saml_entity_id: null,
    scim_configured: false,
    local_admin_initialized: true,
    local_admin_disabled: false,
    ...overrides,
  };
}

function renderLogin(authStatus: AuthStatus, locale: 'en' | 'ko' = 'en', expired = false) {
  return render(
    <LoginView
      authStatus={authStatus}
      locale={locale}
      onLocaleChange={vi.fn()}
      onLoginSuccess={vi.fn()}
      expired={expired}
    />,
    { wrapper: NotificationProvider },
  );
}

describe('LoginView local sign-in', () => {
  it('shows the admin password form directly when no SSO is configured', () => {
    renderLogin(status({}));
    expect(screen.getByLabelText('Admin password')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Use the admin password' })).toBeNull();
    expect(screen.queryByRole('textbox')).toBeNull();
  });

  it('keeps the form behind a disclosure when SSO is configured', async () => {
    const user = userEvent.setup();
    renderLogin(status({ oidc_configured: true }), 'ko');
    expect(screen.getByRole('link', { name: 'OIDC SSO 로그인' })).toBeInTheDocument();
    expect(screen.queryByLabelText('관리자 비밀번호')).toBeNull();

    const toggle = screen.getByRole('button', { name: '관리자 비밀번호로 로그인' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await user.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByLabelText('관리자 비밀번호')).toHaveFocus();
  });

  it('explains an ended session but stays silent on a first visit', () => {
    const { unmount } = renderLogin(status({}));
    expect(screen.queryByRole('alert')).toBeNull();
    unmount();
    renderLogin(status({}), 'ko', true);
    expect(screen.getByRole('alert')).toHaveTextContent('세션이 끝났습니다. 다시 로그인하세요.');
  });

  it('offers no local link when the local admin is disabled', () => {
    renderLogin(status({ saml_configured: true, local_admin_disabled: true }));
    expect(screen.queryByRole('button', { name: 'Use the admin password' })).toBeNull();
    expect(screen.queryByLabelText('Admin password')).toBeNull();
  });
});

describe('theme choice', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    setTheme('system');
  });

  it('pins light or dark, stores it, and returns to the system setting', () => {
    setTheme('dark');
    expect(document.documentElement).toHaveAttribute('data-theme', 'dark');
    expect(localStorage).toHaveLength(1);
    setTheme('system');
    expect(document.documentElement).not.toHaveAttribute('data-theme');
    expect(localStorage).toHaveLength(0);
  });

  it('still applies for this page when storage is blocked', () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('blocked', 'SecurityError');
    });
    setTheme('light');
    expect(document.documentElement).toHaveAttribute('data-theme', 'light');
  });
});
