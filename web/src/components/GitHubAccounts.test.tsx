import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { GitHubAccounts } from './GitHubAccounts';

const org = { id: 'org', name: 'Platform', role: 'owner', plan: 'free' } as never;
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
type Choice = { installation_id: number; account_login: string; state: string };

function mount(query = '', options: { accounts?: Choice[]; refused?: string[]; unconfirmed?: string[]; verified?: boolean; url?: string; role?: string; post?: Response; connected?: boolean } = {}) {
  const go = vi.fn(), reload = vi.fn();
  const fetcher = vi.fn(async (url: string, init?: RequestInit) => {
    if (url.endsWith('/start')) return new Response(JSON.stringify({ authorize_url: options.url ?? 'https://github.com/login/oauth/authorize?client_id=x' }));
    if (init?.method === 'POST') return options.post ?? new Response(JSON.stringify({ installation_id: 987654, account_login: 'acme' }));
    return new Response(JSON.stringify({ verified: options.verified ?? true, github_login: 'mina', accounts: options.accounts ?? [], refused: options.refused ?? [], unconfirmed: options.unconfirmed ?? [] }));
  });
  vi.stubGlobal('fetch', fetcher);
  render(<MemoryRouter initialEntries={[`/integrations${query}`]}><GitHubAccounts org={{ ...(org as object), role: options.role ?? 'owner' } as never} installUrl="https://github.com/apps/x/installations/new" installations={options.connected ? [{ id: 987654, account_login: 'acme', status: 'active' } as never] : []} reload={reload} go={go} /></MemoryRouter>);
  return { fetcher, go, reload };
}

describe('connecting a GitHub account', () => {
  it('sends an admin to GitHub and nowhere else', async () => {
    const { go } = mount();
    expect(screen.getByRole('link', { name: 'Install the App on GitHub' })).toHaveAttribute('href', 'https://github.com/apps/x/installations/new');
    await userEvent.click(screen.getByRole('button', { name: 'Connect GitHub' }));
    expect(go).toHaveBeenCalledWith('https://github.com/login/oauth/authorize?client_id=x');
  });
  it('steps back once an account is connected, and opens again after a failed try', () => {
    mount('', { connected: true });
    expect(screen.getByText('acme')).toBeVisible();
    expect(screen.getByText('Connect another account or add repositories')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Connect GitHub', hidden: true })).not.toBeVisible();
    cleanup();
    mount('?github=failed', { connected: true });
    expect(screen.getByRole('button', { name: 'Connect GitHub' })).toBeVisible();
  });
  it('refuses another address', async () => {
    const { go } = mount('', { url: 'https://github.com.evil.example/login' });
    await userEvent.click(screen.getByRole('button', { name: 'Connect GitHub' }));
    expect(await screen.findByText(/link was rejected/)).toBeInTheDocument();
    expect(go).not.toHaveBeenCalled();
  });
  it('connects only the account that is chosen, and shows no number', async () => {
    const { fetcher, reload } = mount('?github=choose', { accounts: [{ installation_id: 987654, account_login: 'acme', state: 'ready' }, { installation_id: 987655, account_login: 'mina', state: 'other_workspace' }], refused: ['globex'] });
    expect(await screen.findByText('Used by another workspace')).toBeInTheDocument();
    expect(screen.getByText(/You are not an admin of globex/)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/98765/);
    expect(fetcher.mock.calls.every(([, init]) => (init?.method ?? 'GET') === 'GET')).toBe(true);
    await userEvent.click(screen.getByRole('button', { name: 'Connect acme' }));
    expect(await screen.findByText(/acme is connected/)).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledWith('/api/organizations/org/github/connect', expect.objectContaining({ method: 'POST', body: JSON.stringify({ installation_id: 987654 }) }));
    expect(reload).toHaveBeenCalled();
  });
  it('names the missing permission instead of calling an owner a stranger', async () => {
    mount('?github=choose', { unconfirmed: ['acme'] });
    expect(await screen.findByText(/could not confirm your role in acme/)).toBeInTheDocument();
    expect(screen.queryByText(/not an admin|is not installed/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Check again' })).toBeInTheDocument();
  });
  it('lists a connected account once', async () => {
    mount('?github=choose', { connected: true, accounts: [{ installation_id: 987654, account_login: 'acme', state: 'connected' }, { installation_id: 987655, account_login: 'mina', state: 'ready' }] });
    expect(await screen.findByRole('button', { name: 'Connect mina' })).toBeInTheDocument();
    expect(screen.getAllByText('acme')).toHaveLength(1);
  });
  it('says what to do when there is no account, and when the sign-in is old', async () => {
    mount('?github=choose');
    expect(await screen.findByText(/signed in as mina, but the App is not installed/)).toBeInTheDocument();
    cleanup();
    mount('?github=choose', { verified: false });
    expect(await screen.findByText(/took too long/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Connect GitHub' })).toBeEnabled();
  });
  it.each([['cancelled', /You cancelled/], ['failed', /did not confirm/], ['unavailable', /did not answer/], ['expired', /took too long/]])('explains the result %s', (code, text) => {
    mount(`?github=${code}`);
    expect(screen.getByText(text)).toBeInTheDocument();
  });
  it('ignores an unknown result and tells other members to ask an admin', () => {
    mount('?github=%3Cb%3Ehello', { role: 'viewer' });
    expect(document.body.textContent).not.toContain('hello');
    expect(screen.getByText(/Only owners and admins/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Connect GitHub' })).not.toBeInTheDocument();
  });
});
