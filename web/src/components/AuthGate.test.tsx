import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { AuthGate } from './AuthGate';
import { session } from '../test/fixtures';
import { SessionProvider } from '../session';

describe('AuthGate', () => {
  it.each([
    ['Google', 'Sign in with Google'],
    [null, 'Sign in with your identity provider'],
  ])('uses the provider name when available (%s)', async (providerName, expected) => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      ...session,
      auth: { ...session.auth, mode: 'oidc', provider_name: providerName },
    }))));
    render(
      <MemoryRouter>
        <SessionProvider><AuthGate>Workspace</AuthGate></SessionProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByRole('link', { name: expected })).toBeVisible();
  });
  it('offers GitHub beside the provider only when the server says so, and helps a person who comes back', async () => {
    const show = (auth: object) => {
      vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ ...session, auth: { ...session.auth, mode: 'oidc', provider_name: 'Google', ...auth } }))));
      return render(<MemoryRouter><SessionProvider><AuthGate>Workspace</AuthGate></SessionProvider></MemoryRouter>);
    };
    const off = show({});
    expect(await screen.findByRole('link', { name: 'Sign in with Google' })).toBeVisible();
    expect(screen.queryByRole('link', { name: 'Sign in with GitHub' })).toBeNull();
    off.unmount();
    show({ github_login_url: '/api/auth/github/login' });
    expect(await screen.findByRole('link', { name: 'Sign in with GitHub' })).toHaveAttribute('href', '/api/auth/github/login');
    expect(screen.getByRole('link', { name: 'Sign in with Google' })).toBeVisible();
    expect(screen.getByText('Each sign-in has its own workspace. Use the one you used before.')).toBeVisible();
  });
});
