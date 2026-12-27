import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ReplayPanel } from './ReplayPanel';

const none = { status: 'none', reason: null, branch: null, root: null, started_at: null, finished_at: null, next_allowed_at: null, all_inspected: true, skipped: 0, rows: [] };
const row = {
  number: 41, title: 'Open the database', url: 'https://github.com/example/infra/pull/41', merged_at: '2026-12-20T10:00:00Z', commit: 'a'.repeat(40), status: 'checked',
  decision: 'BLOCK CHANGE', headline: 'This change opens a database to the internet.', topics: ['network'], places: [], places_total: 0, reason: null,
};
const place = { address: 'aws_iam_role.app', text: 'assume_role_policy changed', topic: 'permissions' };
const review = { ...row, number: 40, title: 'New role', decision: 'REVIEW REQUIRED', topics: ['permissions'], places: [place], places_total: 3,
  headline: 'Look at 3 places before merging (permissions): aws_iam_role.app: assume_role_policy changed; b: is new; c: is new.' };
const empty = { ...row, decision: null, headline: null, topics: [] };
const missed = { ...empty, number: 39, title: 'Big move', status: 'unchecked', reason: 'This change has too many Terraform files.' };
const other = { ...row, number: 38, title: 'Smaller disk', decision: 'SAFE TO MERGE', headline: 'Nothing new.', url: 'https://evil.example/x' };
const finished = { ...none, status: 'finished', branch: 'main', root: 'infra', started_at: 1, finished_at: 2, next_allowed_at: Date.now() / 1000 + 3000, skipped: 3, rows: [row, review, missed, other] };

function serve(...answers: (object | number)[]) {
  const fetcher = vi.fn<(url: string, options?: RequestInit) => Promise<Response>>(async () => {
    const answer = answers.length > 1 ? answers.shift()! : answers[0]!;
    return typeof answer === 'number' ? new Response(JSON.stringify({ detail: 'not_found' }), { status: answer }) : new Response(JSON.stringify(answer));
  });
  vi.stubGlobal('fetch', fetcher);
  return fetcher;
}
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe('the last merged changes', () => {
  it('starts on one press, shows how far it is and then the answers', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const waiting = { ...empty, status: 'waiting' };
    const fetcher = serve(none, { ...finished, status: 'waiting', rows: [] }, { ...finished, status: 'running', rows: [row, { ...waiting, number: 40 }] }, finished);
    render(<ReplayPanel projectId="p" role="developer" />);
    await userEvent.setup({ advanceTimers: vi.advanceTimersByTime }).click(await screen.findByRole('button', { name: 'Check them now' }));
    expect(fetcher).toHaveBeenLastCalledWith('/api/projects/p/replay', expect.anything());
    expect(fetcher.mock.calls.filter(([, options]) => options?.method === 'POST')).toHaveLength(1);
    expect(await screen.findByText('Checked 1 of 2…')).toBeVisible();
    await act(() => vi.advanceTimersByTimeAsync(4100));
    const counts = (await screen.findByText('BLOCK')).closest('p')!;
    expect(counts).toHaveTextContent('1 BLOCK1 REVIEW1 SAFE1 not checked');
    expect(screen.queryByText(/^Checked/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();   // an hour between two starts
    const calls = fetcher.mock.calls.length;
    await act(() => vi.advanceTimersByTimeAsync(20000));
    expect(fetcher.mock.calls).toHaveLength(calls);   // it asks no more when it is done
    await act(() => vi.advanceTimersByTimeAsync(3_000_000));
    expect(screen.getByRole('button', { name: 'Check them again' })).toBeEnabled();   // and the hour is over
  });
  it('names the places, the reason of a gap and what SAFE does not mean', async () => {
    serve(finished);
    render(<ReplayPanel projectId="p" role="viewer" />);
    const items = (await screen.findAllByRole('listitem')).filter(item => within(item).queryByText(/^Merged/));
    expect(items).toHaveLength(4);
    expect(items[1]).toHaveTextContent('Look at 3 places before merging (permissions).');
    await userEvent.click(within(items[1]!).getByText('The 3 places to look at'));
    expect(within(items[1]!).getByText('aws_iam_role.app')).toBeVisible();
    expect(items[1]).toHaveTextContent('And 2 more.');
    expect(items[2]).toHaveTextContent('Not checked');
    expect(items[2]).toHaveTextContent('too many Terraform files');
    expect(screen.getByText('3 other merged pull requests changed no Terraform there and are not listed.')).toBeVisible();
    expect(within(items[0]!).getByRole('link')).toHaveAttribute('href', row.url);
    expect(within(items[3]!).queryByRole('link')).not.toBeInTheDocument();   // only github.com
    expect(screen.getByText(/It is no proof that a change was secure/)).toBeVisible();
  });
  it('keeps what was checked when it stopped', async () => {
    serve({ ...finished, status: 'stopped', reason: 'Other checks took too long.', next_allowed_at: null, rows: [row, { ...empty, number: 40, status: 'waiting' }] });
    render(<ReplayPanel projectId="p" role="owner" />);
    expect(await screen.findByText('Other checks took too long.')).toBeVisible();
    expect(screen.getByText('Not reached')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Check them again' })).toBeEnabled();
  });
  it('says when nothing was merged', async () => {
    serve({ ...finished, rows: [], skipped: 0, all_inspected: false });
    render(<ReplayPanel projectId="p" role="owner" />);
    expect(await screen.findByText('No merged pull request was found for the branch main.')).toBeVisible();
    expect(screen.getByText(/Only the 100 closed pull requests that were updated last were searched/)).toBeVisible();
  });
  it('says which folder had no change', async () => {
    serve({ ...finished, rows: [], skipped: 15 });
    render(<ReplayPanel projectId="p" role="owner" />);
    expect(await screen.findByText(/None of the 15 merged pull requests that were found changed Terraform in the folder infra/)).toBeVisible();
    expect(screen.queryByText(/Only the 100 closed/)).not.toBeInTheDocument();
  });
  it.each([[[], 3], [[row], 0]])('says when a newer merge can be missing', async (rows, skipped) => {
    serve({ ...finished, rows, skipped, all_inspected: false });
    render(<ReplayPanel projectId="p" role="owner" />);
    expect(await screen.findByText(/A merged one can be missing here/)).toBeVisible();
  });
  it('is not there when it is switched off, or for a viewer without a result', async () => {
    const first = serve(404);
    const { container, unmount } = render(<ReplayPanel projectId="p" role="owner" />);
    await waitFor(() => expect(container).toBeEmptyDOMElement());
    expect(first).toHaveBeenCalledTimes(1);
    unmount(); serve(none);
    const viewer = render(<ReplayPanel projectId="p" role="viewer" />);
    await waitFor(() => expect(viewer.container).toBeEmptyDOMElement());
  });
});
