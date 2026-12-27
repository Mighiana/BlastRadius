import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Session } from '../api';
import type { OverviewData } from '../overview-api';
import { SessionProvider } from '../session';
import { account, organization } from '../test/fixtures';
import Overview from './Overview';

const check = {
  id: 'c1', project_id: 'p1', base_label: 'main', candidate_label: 'open-ssh', candidate_ref: null, input_type: 'hcl',
  created_at: 1_790_000_000, status: 'succeeded' as const, decision: 'BLOCK CHANGE',
};
const filled: OverviewData = {
  days: 30, generated_at: 1_790_000_100,
  totals: { checks: 4, blocked: 1, review: 1, safe: 1, failed: 1, running: 0, paths_added: 1, paths_removed: 0, verified_fixes: 1 },
  project_total: 2, projects: [
    { id: 'p1', name: 'payments', archived: false, repository: 'example/payments', checks: 4, latest: check },
    { id: 'p2', name: 'website', archived: false, repository: null, checks: 0, latest: null },
  ], recent: [check],
};
const empty: OverviewData = {
  ...filled, projects: [], recent: [], project_total: 0,
  totals: { checks: 0, blocked: 0, review: 0, safe: 0, failed: 0, running: 0, paths_added: 0, paths_removed: 0, verified_fixes: 0 },
};
function mount(data: OverviewData | number, org: Partial<Session['organizations'][number]> = {}) {
  const current = { ...account, organizations: [{ ...organization, ...org }] };
  const fetcher = vi.fn(async (url: string) => {
    if (url === '/api/me') return new Response(JSON.stringify(current));
    return typeof data === 'number' ? new Response('{"detail":"unavailable"}', { status: data }) : new Response(JSON.stringify(data));
  });
  vi.stubGlobal('fetch', fetcher);
  render(<MemoryRouter initialEntries={['/overview']}><SessionProvider><Overview /></SessionProvider></MemoryRouter>);
  return fetcher;
}

describe('workspace overview', () => {
  it('shows only the counts from the server and links to the results', async () => {
    mount(filled);
    expect(await screen.findByRole('heading', { name: '4 checks in the last 30 days: 1 blocked, 1 to review' })).toBeVisible();
    expect(screen.getByText('Could not be checked').closest('div')).toHaveTextContent('1');
    expect(screen.queryByText('Still running')).not.toBeInTheDocument();
    const table = within(screen.getByRole('table'));
    expect(table.getByRole('link', { name: 'main → open-ssh' })).toHaveAttribute('href', '/history?organization=org&project=p1&analysis=c1');
    expect(table.getByText('No check in this period')).toBeVisible();
    expect(screen.getByText(/changes left/)).toHaveTextContent('74 changes left');
  });
  it('leads a new workspace to the first result and never shows an empty chart', async () => {
    mount(empty);
    expect(await screen.findByRole('heading', { name: 'Get to your first result' })).toBeVisible();
    expect(within(screen.getByRole('region', { name: 'Get to your first result' })).getByRole('link', { name: 'Check a change' })).toHaveAttribute('href', '/dashboard?organization=org');
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });
  it('does not offer actions that a viewer cannot use', async () => {
    mount(empty, { role: 'viewer' });
    await screen.findByRole('heading', { name: 'Get to your first result' });
    expect(screen.queryByRole('link', { name: /Create a project|Check a change/ })).not.toBeInTheDocument();
  });
  it('offers only periods the plan keeps', async () => {
    const usage = { ...organization.usage, limits: { ...organization.usage.limits, retention_days: 90 } };
    const fetcher = mount(filled, { usage });
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText('Period'), 'Last 90 days');
    await waitFor(() => expect(fetcher.mock.calls.some(([url]) => url.endsWith('/overview?days=90'))).toBe(true));
  });
  it('says when the overview cannot be loaded', async () => {
    mount(503);
    expect(await screen.findByRole('button', { name: 'Try again' })).toBeVisible();
    expect(screen.queryByText(/checks in the last/)).not.toBeInTheDocument();
  });
});
