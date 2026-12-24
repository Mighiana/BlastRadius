import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { Job, Report } from '../api';
import { queued, risky } from '../test/fixtures';
import { CheckComparison } from './CheckComparison';
import { compareChecks } from './comparison';

const finding = (title: string) => ({ kind: 'public_admin_port', severity: 'HIGH', resource: 'aws_security_group.web', title });
const job = (id: string, created_at: number, result: Partial<Report>): Job => ({
  ...queued, id, created_at, status: 'succeeded', decision: 'BLOCK CHANGE', result: { ...risky, ...result },
});
const older = job('old', 10, { new_findings: [finding('Port 22 is public'), finding('Port 3389 is public')] });
const newer = job('new', 20, { new_findings: [finding('Port 22 is public'), finding('Port 80 is public')], new_critical_paths: [] });

describe('comparison of two checks', () => {
  it('separates what is gone, new and unchanged', () => {
    const result = compareChecks(older, newer)!;
    expect(result.findings).toEqual({ fresh: ['Port 80 is public'], still: ['Port 22 is public'], gone: ['Port 3389 is public'] });
    expect(result.paths.gone).toHaveLength(risky.new_critical_paths.length);
    expect(result).toMatchObject({ incomplete: false, policyChanged: false });
  });
  it('needs two results and points out incomplete checks and other rules', () => {
    expect(compareChecks(older, { ...newer, result: null })).toBeNull();
    const changed = { ...job('x', 20, { analysis_complete: false }), policy_snapshot: { source: 'project', version: 2, rules: { version: 1 } } } as unknown as Job;
    expect(compareChecks(older, changed)).toMatchObject({ incomplete: true, policyChanged: true });
  });
  it('orders the checks by time, whichever one is open', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url.includes('/projects/')
      ? { analyses: [{ ...newer, result: null }, { ...older, result: null }], total: 2, limit: 50, offset: 0 } : newer))));
    const user = userEvent.setup();
    render(<CheckComparison job={older} />);
    await user.click(screen.getByText('Compare with another check'));
    const select = await screen.findByLabelText('Other check');
    expect(select).toHaveTextContent('Choose a check');
    await user.selectOptions(select, 'new');
    const region = await screen.findByRole('region', { name: 'Comparison of two checks' });
    expect(region).toHaveTextContent('No longer reported (1)Port 3389 is public');
    expect(region).toHaveTextContent('Reported for the first time (1)Port 80 is public');
  });
});
