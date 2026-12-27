import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { account, organization } from '../test/fixtures';
import { ApiError } from '../api';
import { SessionProvider } from '../session';
import Billing from './Billing';

const catalog = { payments_enabled: false, mode: 'commercial_beta', plans: [] };
const usage = { ...organization.usage, analyses: 20, remaining: { analyses_per_month: 5, projects: 0, members: 1 }, resets_at: Date.UTC(2027, 0, 1) / 1000 };
function serve(role: string, calls: string[] = []) {
  const me = { ...account, organizations: [{ ...organization, role }] };
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    calls.push(url);
    return new Response(JSON.stringify(url === '/api/me' ? me : url === '/api/plans' ? catalog
      : url.endsWith('/usage/history') ? { months: [{ period: '2026-12', analyses: 20, exports: 3 }, { period: '2026-11', analyses: 1200, exports: 0 }] }
        : url.endsWith('/plan-history') ? { changes: [{ changed_at: Date.UTC(2026, 11, 2) / 1000, before: 'free', after: 'pro', limits: null }] }
          : usage));
  }));
  render(<MemoryRouter><SessionProvider><Billing /></SessionProvider></MemoryRouter>);
  return calls;
}

describe('usage and plan history', () => {
  it('shows what is left, the reset date, earlier months and plan changes to an owner', async () => {
    serve('owner');
    expect(await screen.findByText(/5 changes left this month\. Resets 1 January 2027 \(UTC\)\. You can still add 0 projects and 1 member\./)).toBeInTheDocument();
    const months = within(await screen.findByRole('table', { name: 'Usage by month (UTC)' }));
    expect(months.getByRole('row', { name: '2026-11 1,200 0' })).toBeInTheDocument();
    const plans = within(await screen.findByRole('table', { name: 'Plan changes' }));
    expect(plans.getByRole('row', { name: '2 December 2026 Free Starter' })).toBeInTheDocument();
  });
  it('does not request the plan history for a member who may not read it', async () => {
    const calls = serve('viewer');
    await screen.findByRole('table', { name: 'Usage by month (UTC)' });
    expect(screen.queryByRole('table', { name: 'Plan changes' })).not.toBeInTheDocument();
    expect(calls.some(url => url.endsWith('/plan-history'))).toBe(false);
  });
});

describe('plan limit messages', () => {
  it.each([
    ['analysis_quota_exceeded', /used all changes of its plan for this month/],
    ['projects_quota_exceeded', /project limit/],
    ['members_quota_exceeded', /pending invitations share the seat limit/],
    ['member_limit_reached', /All seats of this workspace are taken\. Ask an owner to free a seat\./],
    ['unknown_code', /not available on the workspace's current plan or its limit is reached/],
  ])('%s names the limit', (code, text) => {
    expect(new ApiError(402, code, null).message).toMatch(text);
  });
});
