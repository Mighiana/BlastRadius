import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { risky } from '../test/fixtures';
import Landing from './Landing';

const example = { root_cause: 'none', stages: ['safe', 'risky'], headline: 'Text.' };
const scenarios = [
  { ...example, id: 'instance_size', title: 'Larger server', change: 'instance_type: t3.micro -> t3.large', decision: 'SAFE TO MERGE' },
  // The service is still computing this one.
  { ...example, id: 'public_bucket', title: 'Public sensitive S3 bucket', change: 'a -> b', decision: null },
  // The engine changed its mind about this one.
  { ...example, id: 'public_database', title: 'Database with a public address', change: 'c -> d', decision: 'BLOCK CHANGE' },
];
const checked = { ...risky, remediation: { ...risky.remediation, diff: '- cidr_blocks = ["0.0.0.0/0"]\n+ cidr_blocks = ["10.0.0.0/24"]',
  verification: { status: 'verified', decision: 'SAFE TO MERGE', analysis_complete: true, critical_paths_before: 1, critical_paths_after: 0, summary: 'Checked.' } } };
function show(fail = false) {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (fail) throw new TypeError('Network error');
    return new Response(JSON.stringify(url.endsWith('/scenarios') ? { scenarios } : checked));
  }));
  render(<MemoryRouter><Landing /></MemoryRouter>);
}

it('shows an example under an answer only when the engine gave exactly that answer', async () => {
  show();
  const safe = await screen.findByRole('link', { name: /Larger server/ });
  expect(within(safe).getByText('instance_type: t3.micro → t3.large')).toBeVisible();
  expect(safe).toHaveAttribute('href', '/demo?example=instance_size');
  expect(safe.closest('li')).toHaveTextContent('SAFE TO MERGE');
  expect(screen.queryByText('Public sensitive S3 bucket')).not.toBeInTheDocument();
  expect(screen.queryByText('Database with a public address')).not.toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'See all 3 examples' })).toHaveAttribute('href', '/demo');
});
it('keeps the demo short but still says what a path does not prove', async () => {
  show();
  const answer = await screen.findByRole('region', { name: 'Analysis decision' });
  expect(within(answer).getByText(/not proof of an attack/)).toBeVisible();
  expect(within(answer).queryByRole('group', { name: /Heuristic score/ })).not.toBeInTheDocument();
  expect(within(answer).queryByText('Read this path as text')).not.toBeInTheDocument();
});
it('says how the typical projects were judged, also where a harmless edit still needs a review', () => {
  show();
  const table = screen.getByRole('table');
  expect(within(table).getAllByRole('row')).toHaveLength(5);
  expect(within(table).getByRole('row', { name: /^Website/ })).toHaveTextContent('5 of 6');
  expect(within(table).getByRole('row', { name: /^Servers/ })).toHaveTextContent('8 of 9');
  expect(screen.getByText(/Caught means BLOCK CHANGE or REVIEW REQUIRED/)).toBeVisible();
});
it('shows the steps with an AI assistant with the decisions of the engine', async () => {
  show();
  const steps = within(await screen.findByRole('list', { name: 'Example with an AI assistant' })).getAllByRole('listitem');
  expect(steps).toHaveLength(5);
  expect(steps[1]).toHaveTextContent('0.0.0.0/0');
  expect(steps[2]).toHaveTextContent(risky.decision);
  expect(steps[4]).toHaveTextContent('SAFE TO MERGE');
});
it('shows no example and no checked fix when the engine cannot be reached', async () => {
  show(true);
  expect((await screen.findAllByRole('alert')).length).toBeGreaterThan(1);
  expect(screen.getAllByText('BLOCK CHANGE')).toHaveLength(1);
  expect(screen.queryByRole('group', { name: 'Checked fix' })).not.toBeInTheDocument();
  expect(screen.queryByRole('list', { name: 'Example with an AI assistant' })).not.toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'See the examples' })).toBeVisible();
});
