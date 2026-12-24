import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { risky } from '../test/fixtures';
import Landing from './Landing';

const scenarios = [
  { id: 'instance_size', title: 'Larger server', root_cause: 'none', change: 'instance_type: t3.micro -> t3.large', stages: ['safe', 'risky'], decision: 'SAFE TO MERGE', headline: 'Nothing new.' },
  { id: 'public_ssh', title: 'Public SSH exposure', root_cause: 'network', change: 'a -> b', stages: ['safe', 'risky', 'remediated'], decision: null, headline: null },
];
function show(fail = false) {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (fail) throw new TypeError('Network error');
    return new Response(JSON.stringify(url.endsWith('/scenarios') ? { scenarios } : url.startsWith('/api/demo') ? risky : { payments_enabled: false, mode: 'commercial_beta', plans: [] }));
  }));
  render(<MemoryRouter><Landing /></MemoryRouter>);
}

it('lists each example with the answer the engine gave and links to it', async () => {
  show();
  const safe = await screen.findByRole('link', { name: /Larger server/ });
  expect(within(safe).getByText('SAFE TO MERGE')).toBeVisible();
  expect(within(safe).getByText('instance_type: t3.micro → t3.large')).toBeVisible();
  expect(safe).toHaveAttribute('href', '/demo?example=instance_size');
  // The service is still computing this one: no decision is invented.
  const waiting = screen.getByRole('link', { name: /Public SSH exposure/ });
  expect(waiting).toHaveTextContent('Open the example to see the answer.');
  expect(within(waiting).queryByText(/BLOCK|SAFE|REVIEW/)).not.toBeInTheDocument();
});
it('shows no answers and no checked fix when the engine cannot be reached', async () => {
  show(true);
  expect((await screen.findAllByRole('alert')).length).toBeGreaterThan(1);
  expect(screen.queryByRole('list', { name: 'How this example fix was checked' })).not.toBeInTheDocument();
  expect(screen.getByText(/The checked fix appears here/)).toBeVisible();
});
