import { type ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { account, organization, project, session } from '../test/fixtures';
import { SessionProvider } from '../session';
import { Pricing } from './Billing';
import Billing from './Billing';
import Integrations from './Integrations';
import Trust from './Trust';
import Guide from './Guide';

const catalog = { payments_enabled: false, mode: 'commercial_beta', plans: [
  { code: 'free', name: 'Free', monthly_price_usd: 0, yearly_price_usd: null, price_status: 'free', assignment: 'signup', configurable: false, limits: organization.usage.limits, features: organization.usage.features },
  ...(['pro', 'team', 'enterprise'] as const).map(code => ({ code, name: { pro: 'Starter', team: 'Team', enterprise: 'Enterprise' }[code], monthly_price_usd: { pro: 29, team: 99, enterprise: null }[code], yearly_price_usd: { pro: 290, team: 990, enterprise: null }[code], price_status: 'proposed', assignment: 'operator_beta', configurable: code === 'enterprise', limits: { ...organization.usage.limits, analyses_per_month: 777, retention_days: 123 }, features: { ...organization.usage.features, sarif: true } })),
] };
function mount(children: ReactNode) {
  return render(<MemoryRouter><SessionProvider>{children}</SessionProvider></MemoryRouter>);
}
describe('API-backed plans and retention', () => {
  it('uses catalog values, keeps paid actions disabled and makes Free onboarding reachable', async () => {
    const fetcher = vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? session : catalog)));
    vi.stubGlobal('fetch', fetcher);
    mount(<Pricing />);
    await screen.findByRole('heading', { name: 'Enterprise' });
    expect(screen.getAllByText('777')).toHaveLength(2);
    expect(screen.getAllByText('123 days')).toHaveLength(2);
    // Enterprise: the price and all four limits, never a number that is not agreed yet.
    expect(screen.getAllByText('By agreement')).toHaveLength(5);
    expect(screen.getAllByText('SARIF reports for code scanning')).toHaveLength(3);
    expect(screen.getByRole('link', { name: 'Get started' })).toHaveAttribute('href', '/dashboard');
    expect(screen.queryByRole('button', { name: /checkout|upgrade|subscribe/i })).not.toBeInTheDocument();
    expect(screen.getByText(/cannot be bought yet/)).toBeInTheDocument();
    expect(screen.queryByText('Your own rules for each project')).not.toBeInTheDocument();
    const starter = within(screen.getByRole('article', { name: 'Starter' }));
    expect(starter.getByText('$29')).toBeInTheDocument();
    expect(starter.getByText('a month, or $290 a year. Proposed price.')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'The first 10 teams pay half' })).toBeInTheDocument();
    expect(screen.getByText(/One pull request counts once a month/)).toBeInTheDocument();
    expect(fetcher.mock.calls.every(([url]) => url === '/api/me' || url === '/api/plans')).toBe(true);
  });
  it('shows plans before sign-in on /billing when signed out and uses accurate Free wording', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? session : catalog))));
    mount(<Billing />);
    expect(await screen.findByRole('heading', { name: 'Plans and pricing' })).toBeInTheDocument();
    expect(screen.getByText(/Paid plans are proposed prices and cannot be bought yet/)).toBeInTheDocument();
    expect(await screen.findByText('The same analysis as every other plan')).toBeInTheDocument();
    const freeHeading = screen.getByRole('heading', { name: 'Free' });
    const signInHeading = screen.getByRole('heading', { name: 'Sign in to your workspace' });
    expect(freeHeading.compareDocumentPosition(signInHeading) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
  it('explains that a shared result link requires workspace sign-in when signed out', async () => {
    window.history.replaceState({}, '', '/dashboard?analysis=abc-123');
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? session : catalog))));
    mount(<Billing />);
    expect(await screen.findByRole('heading', { name: 'Sign in to view this result' })).toBeInTheDocument();
    expect(screen.getByText(/You opened a link to a saved result/)).toBeInTheDocument();
    window.history.replaceState({}, '', '/');
  });
  it('reads current usage rather than hardcoding session limits', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? account : url === '/api/plans' ? catalog : { ...organization.usage, analyses: 12, exports: 4, limits: { ...organization.usage.limits, retention_days: 17 } }))));
    mount(<Billing />);
    expect(await screen.findByText('17 days')).toBeInTheDocument();
    expect(screen.getByRole('progressbar', { name: 'Changes used this month' })).toHaveAttribute('value', '12');
    expect(screen.getByText(/Payments are switched off/)).toBeInTheDocument();
  });
  it('shows no Get started button on the Free card for a paid workspace', async () => {
    const proOrg = { ...organization, plan: 'pro' as const, usage: { ...organization.usage, plan: 'pro' as const } };
    const proAccount = { ...account, organizations: [proOrg] };
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? proAccount : url === '/api/plans' ? catalog : proOrg.usage))));
    mount(<Billing />);
    const freeCard = (await screen.findByRole('heading', { name: 'Free' })).closest('article')!;
    expect(within(freeCard).queryByRole('link', { name: /Get started/ })).not.toBeInTheDocument();
    expect(within(freeCard).queryByRole('button')).not.toBeInTheDocument();
    const proCard = screen.getByRole('heading', { name: 'Starter' }).closest('article')!;
    expect(within(proCard).getByRole('button', { name: 'Current plan' })).toBeDisabled();
  });
});

describe('GitHub connection status', () => {
  const configuration = { configured: false, available: false, mode: 'operator_registration', self_service: false, app_slug: null, installation_url: null, reason: 'github_not_configured', permissions: { contents: 'read', metadata: 'read', checks: 'write', pull_requests: 'write' } };
  it('renders clear unavailable guidance and GitHub Actions link without raw internal code', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? account : url === '/api/github/config' ? configuration : url.includes('/installations') ? { installations: [] } : url.includes('/github') ? { connection: null, latest_run: null } : { projects: [project] }))));
    mount(<Integrations />);
    expect(await screen.findByText(/The GitHub App is not set up on this server yet/)).toBeInTheDocument();
    await screen.findByText('No repository connected to this project.');
    expect(screen.queryByText('github_not_configured')).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Set up GitHub Actions' })).toHaveAttribute('href', '/guide#actions');
    expect(screen.queryByRole('link', { name: 'Open GitHub App installation' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Connect verified repository' })).not.toBeInTheDocument();
  });
  it('links only returned PR/check identities and confirms disconnect without uninstalling', async () => {
    let disconnected = false;
    const fetcher = vi.fn(async (url: string, options?: RequestInit) => {
      if (options?.method === 'DELETE') disconnected = true;
      return new Response(JSON.stringify(url === '/api/me' ? account : url === '/api/github/config' ? { ...configuration, configured: true, available: true, app_slug: 'blastradius', installation_url: 'https://github.com/apps/blastradius/installations/new', reason: 'operator_registration_required' }
        : url.includes('/installations') ? { installations: [{ id: 12, account_id: 13, account_login: 'example', status: 'active', verified_at: 1 }] }
          : url.endsWith('/health') ? { state: 'healthy', checked_at: 1 } : url.includes('/github') ? { connection: { id: 'connection', installation_id: 12, repository_id: 42, full_name: 'example/repo', status: disconnected ? 'disconnected' : 'active', created_at: 1 }, latest_run: { id: 'run', analysis_id: 'analysis', pull_number: 9, base_sha: 'a'.repeat(40), head_sha: 'b'.repeat(40), base_ref: 'main', head_ref: 'feature', head_repository_id: 42, status: 'published', error: null, check_id: 123 } }
            : { projects: [project] }));
    });
    vi.stubGlobal('fetch', fetcher);
    mount(<Integrations />);
    expect(await screen.findByRole('link', { name: 'Open pull request' })).toHaveAttribute('href', 'https://github.com/example/repo/pull/9');
    expect(screen.getByRole('link', { name: 'Open check' })).toHaveAttribute('href', 'https://github.com/example/repo/runs/123');
    expect(screen.getByRole('link', { name: 'Open analysis' })).toHaveAttribute('href', '/dashboard?project=project&analysis=analysis');
    await userEvent.click(screen.getByRole('button', { name: 'Disconnect project' }));
    expect(fetcher.mock.calls.some(([, options]) => options?.method === 'DELETE')).toBe(false);
    await userEvent.click(screen.getByRole('button', { name: 'Confirm disconnect' }));
    await screen.findByText('disconnected', { exact: true });
    expect(fetcher).toHaveBeenCalledWith('/api/projects/project/github', expect.objectContaining({ method: 'DELETE' }));
  });
  const repositories = (items: { id: number; name: string; private?: boolean; connected_project?: { id: string; name: string; active: boolean } | null; in_use?: boolean }[], extra = {}) => ({
    repositories: items.map(item => ({ id: item.id, full_name: `example/${item.name}`, owner: 'example', name: item.name, private: item.private ?? true, connected_project: item.connected_project ?? null, in_use: item.in_use ?? !!item.connected_project })),
    total: items.length, available: items.length, page: 1, per_page: 20, truncated: false, fetched_at: 1, ...extra,
  });
  function picker(list: (url: URL) => unknown, installations = [{ id: 12, account_id: 13, account_login: 'example', status: 'active', verified_at: 1 }]) {
    let connection: unknown = null;
    const fetcher = vi.fn(async (input: string, options?: RequestInit) => {
      const url = new URL(input, 'http://localhost');
      if (options?.method === 'PUT') {
        const body = JSON.parse(String(options.body)) as { repository_id: number };
        connection = { id: 'c', installation_id: 12, repository_id: body.repository_id, full_name: 'example/infra', status: 'active', created_at: 1 };
        return new Response(JSON.stringify(connection));
      }
      const path = url.pathname;
      const body = path === '/api/me' ? account : path === '/api/github/config' ? { ...configuration, configured: true, available: true, installation_url: 'https://github.com/apps/blastradius/installations/new', reason: 'operator_registration_required' }
        : path.endsWith('/repositories') ? list(url) : path.endsWith('/installations') ? { installations }
          : path.endsWith('/github/health') ? { state: 'healthy', checked_at: 1 } : path.endsWith('/github') ? { connection, latest_run: null } : { projects: [project] };
      return body instanceof Response ? body : new Response(JSON.stringify(body));
    });
    vi.stubGlobal('fetch', fetcher);
    mount(<Integrations />);
    return fetcher;
  }
  it('connects a repository chosen by name, after confirmation, without asking for any number', async () => {
    const fetcher = picker(() => repositories([{ id: 42, name: 'infra' }, { id: 43, name: 'website', private: false }, { id: 44, name: 'taken', connected_project: { id: 'p2', name: 'Other project', active: true } }, { id: 45, name: 'parked', connected_project: { id: 'p3', name: 'Old project', active: false } }, { id: 46, name: 'elsewhere', in_use: true }]));
    const option = await screen.findByRole('radio', { name: /example\/infra.*Private/ });
    expect(screen.getByRole('radio', { name: /example\/website.*Public/ })).toBeEnabled();
    expect(screen.getByRole('radio', { name: /taken.*Connected to Other project/ })).toBeDisabled();
    expect(screen.getByRole('radio', { name: /parked.*Belongs to Old project \(disconnected\)\. Connect it again in that project/ })).toBeDisabled();
    expect(screen.getByRole('radio', { name: /elsewhere.*Already in use/ })).toBeDisabled();
    expect(screen.queryByLabelText(/repository ID/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('spinbutton')).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/\b(12|42|43)\b/);
    await userEvent.click(option);
    await userEvent.click(screen.getByRole('button', { name: 'Connect example/infra' }));
    expect(fetcher.mock.calls.some(([, options]) => options?.method === 'PUT')).toBe(false);
    expect(within(screen.getByRole('group', { name: 'Confirm connection' })).getByText(/every pull request/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Confirm connection' }));
    await waitFor(() => expect(fetcher).toHaveBeenCalledWith('/api/projects/project/github', expect.objectContaining({ method: 'PUT', body: JSON.stringify({ installation_id: 12, repository_id: 42 }) })));
    expect(await screen.findByText(/example\/infra is connected\. Open a pull request/)).toBeInTheDocument();
    expect(await screen.findByText(/Health: Healthy/)).toBeInTheDocument();
    expect(screen.queryByRole('radio')).not.toBeInTheDocument();
    expect(screen.getByText('Choose a repository').closest('li')).toHaveClass('done');
    expect(screen.getByText('Run the first check').closest('li')).not.toHaveClass('done');
  });
  it('asks GitHub again for one request only after "Refresh list"', async () => {
    const seen: string[] = [];
    picker(url => { seen.push(url.search); return repositories([{ id: 1, name: 'one' }], { total: 45, available: 45, page: Number(url.searchParams.get('page')) }); });
    await screen.findByRole('radio', { name: /one/ });
    await userEvent.click(screen.getByRole('button', { name: 'Refresh list' }));
    await waitFor(() => expect(seen.at(-1)).toContain('refresh=true'));
    await screen.findByText('Page 1 of 3');
    const next = screen.getByRole('button', { name: 'Next' });
    next.focus();
    await userEvent.keyboard('{Enter}');
    await screen.findByText('Page 2 of 3');
    expect(next).toHaveFocus();
    expect(seen.at(-1)).not.toContain('refresh');
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search repositories' }), 'o');
    await waitFor(() => expect(seen.at(-1)).toContain('q=o'));
    expect(seen.at(-1)).not.toContain('refresh');
  });
  it('does not blame the GitHub selection when the list was cut', async () => {
    picker(() => repositories([], { available: 2000, truncated: true }));
    await userEvent.type(await screen.findByRole('searchbox', { name: 'Search repositories' }), 'zzz');
    expect(await screen.findByText(/may exist without being shown/)).toBeInTheDocument();
    expect(screen.queryByText(/not selected in the App installation/)).not.toBeInTheDocument();
  });
  it('searches on the server, pages, and refreshes the list', async () => {
    const seen: string[] = [];
    picker(url => {
      seen.push(url.search);
      const q = url.searchParams.get('q');
      const page = Number(url.searchParams.get('page'));
      if (q === 'zzz') return repositories([], { available: 45 });
      return repositories([{ id: page, name: `repo-page-${page}` }], { total: 45, available: 45, page });
    });
    await screen.findByRole('radio', { name: /repo-page-1/ });
    expect(screen.getByText('Page 1 of 3')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Previous' })).toHaveAttribute('aria-disabled', 'true');
    await userEvent.click(screen.getByRole('button', { name: 'Next' }));
    await screen.findByRole('radio', { name: /repo-page-2/ });
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search repositories' }), 'zzz');
    expect(await screen.findByText(/No repository matches “zzz”/)).toBeInTheDocument();
    expect(seen.at(-1)).toContain('q=zzz&page=1');
    await userEvent.clear(screen.getByRole('searchbox', { name: 'Search repositories' }));
    await screen.findByRole('radio', { name: /repo-page-1/ });
    await userEvent.click(screen.getByRole('button', { name: 'Refresh list' }));
    await waitFor(() => expect(seen.at(-1)).toContain('refresh=true'));
  });
  it('explains an empty installation, a rate limit, and a missing installation', async () => {
    let mode = 'empty';
    picker(() => mode === 'empty' ? repositories([]) : new Response(JSON.stringify({ detail: 'github_rate_limited' }), { status: 429 }));
    expect(await screen.findByText(/cannot see any repository/)).toBeInTheDocument();
    mode = 'limited';
    await userEvent.click(screen.getByRole('button', { name: 'Refresh list' }));
    expect(await screen.findByText(/GitHub is limiting requests right now/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });
  it('guides to installation when nothing is verified, and asks which account when there are several', async () => {
    picker(() => repositories([]), []);
    expect(await screen.findByText(/Connect a GitHub account in step 1 above first/)).toBeInTheDocument();
    expect(screen.getByText('Install the GitHub App').closest('li')).not.toHaveClass('done');
    expect(screen.getAllByRole('link', { name: 'Open GitHub App installation' })[0]).toHaveAttribute('href', 'https://github.com/apps/blastradius/installations/new');
  });
  it('lists several accounts by name and loads repositories only after a choice', async () => {
    const fetcher = picker(() => repositories([{ id: 1, name: 'infra' }]), [
      { id: 12, account_id: 13, account_login: 'example', status: 'active', verified_at: 1 },
      { id: 14, account_id: 15, account_login: 'second', status: 'active', verified_at: 1 },
      { id: 16, account_id: 17, account_login: 'gone', status: 'deleted', verified_at: 1 }]);
    const select = await screen.findByLabelText('GitHub account');
    expect(within(select).queryByRole('option', { name: 'gone' })).not.toBeInTheDocument();
    expect(fetcher.mock.calls.some(([url]) => String(url).includes('/repositories'))).toBe(false);
    await userEvent.selectOptions(select, 'second');
    await screen.findByRole('radio', { name: /infra/ });
    expect(fetcher.mock.calls.some(([url]) => String(url).includes('/installations/14/repositories'))).toBe(true);
  });
  it.each([
    ['repository_unavailable', /Health: Repository not reachable/],
    ['installation_suspended', /Health: App suspended/],
    ['permissions_missing', /Health: Permissions missing/],
    ['rate_limited', /Not checked: GitHub rate limit/],
  ])('shows connection health %s with what to do', async (state, text) => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? account : url === '/api/github/config' ? { ...configuration, configured: true, available: true }
      : url.endsWith('/installations') ? { installations: [{ id: 12, account_id: 13, account_login: 'example', status: 'active', verified_at: 1 }] }
        : url.endsWith('/health') ? { state, checked_at: 1 }
          : url.endsWith('/github') ? { connection: { id: 'c', installation_id: 12, repository_id: 42, full_name: 'example/repo', status: 'active', created_at: 1 }, latest_run: null } : { projects: [project] }))));
    mount(<Integrations />);
    expect(await screen.findByText(text)).toBeInTheDocument();
  });
  it.each([['pending', 'healthy'], ['published', 'repository_unavailable']])('does not report setup as complete for a %s run with health %s', async (status, state) => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/me' ? account : url === '/api/github/config' ? { ...configuration, configured: true, available: true }
      : url.endsWith('/installations') ? { installations: [{ id: 12, account_id: 13, account_login: 'example', status: 'active', verified_at: 1 }] }
        : url.endsWith('/health') ? { state, checked_at: 1 }
          : url.endsWith('/github') ? { connection: { id: 'c', installation_id: 12, repository_id: 42, full_name: 'example/repo', status: 'active', created_at: 1 }, latest_run: { id: 'run', analysis_id: null, pull_number: 9, base_sha: 'a'.repeat(40), head_sha: 'b'.repeat(40), base_ref: 'main', head_ref: 'feature', head_repository_id: 42, status, error: null, check_id: null } } : { projects: [project] }))));
    mount(<Integrations />);
    expect(await screen.findByText(/Health: /)).toBeInTheDocument();
    expect(screen.queryByText(/Setup complete/)).not.toBeInTheDocument();
    expect(screen.queryByText(/are being checked/)).not.toBeInTheDocument();
  });
});

describe('trust templates', () => {
  it.each(['security', 'privacy', 'terms'] as const)('shows %s without internal review notes and with functional navigation', kind => {
    render(<MemoryRouter><Trust kind={kind} /></MemoryRouter>);
    expect(screen.queryByText(/LEGAL REVIEW REQUIRED|before commercial launch/i)).not.toBeInTheDocument();
    if (kind === 'security') expect(screen.getByRole('link', { name: 'Report privately on GitHub' })).toHaveAttribute('href', 'https://github.com/Mighiana/BlastRadius/security/advisories/new');
    const navigation = screen.getByRole('navigation', { name: 'Trust pages' });
    expect(within(navigation).getByRole('link', { name: 'Security' })).toHaveAttribute('href', '/security');
    expect(within(navigation).getByRole('link', { name: 'Privacy' })).toHaveAttribute('href', '/privacy');
    expect(within(navigation).getByRole('link', { name: 'Terms' })).toHaveAttribute('href', '/terms');
  });
  it('uses plain workspace wording on /privacy and adds Back to top links on /guide', () => {
    const { unmount } = render(<MemoryRouter><Trust kind="privacy" /></MemoryRouter>);
    expect(screen.getByText(/Deleting a report or workspace also removes its feedback/)).toBeInTheDocument();
    expect(screen.queryByText(/analysis or tenant/)).not.toBeInTheDocument();
    unmount();
    render(<MemoryRouter><Guide /></MemoryRouter>);
    const backLinks = screen.getAllByRole('link', { name: 'Back to top' });
    expect(backLinks).toHaveLength(2);
    backLinks.forEach(link => expect(link).toHaveAttribute('href', '#guide-top'));
  });
});
