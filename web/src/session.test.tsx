import { StrictMode } from 'react';
import { act, render, screen, waitFor } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { SessionProvider, useSession } from './session';
import { session } from './test/fixtures';

function Status() {
  const { loading, session: current } = useSession();
  return <p>{loading ? 'Loading' : current?.csrf_token}</p>;
}
it('coalesces strict-mode session initialization to avoid racing CSRF cookies', async () => {
  const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify(session)));
  vi.stubGlobal('fetch', fetcher);
  render(<StrictMode><SessionProvider><Status /></SessionProvider></StrictMode>);
  await waitFor(() => expect(screen.getByText('test-csrf')).toBeVisible());
  expect(fetcher).toHaveBeenCalledTimes(1);
});
it('shows nothing private after a sign-out, also when the service cannot answer', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(new Response(JSON.stringify(session)))
    .mockResolvedValue(new Response(JSON.stringify({ detail: 'internal_error' }), { status: 500 })));
  let leave: () => Promise<void> = async () => undefined;
  function Leave() { leave = useSession().signedOut; return null; }
  render(<SessionProvider><Status /><Leave /></SessionProvider>);
  await screen.findByText('test-csrf');
  await act(async () => { await leave(); });
  expect(screen.queryByText('test-csrf')).not.toBeInTheDocument();
});
it.each([[500, 'internal_error', true], [401, 'authentication_required', false]] as const)('after %d keeps the signed-in person: %s %s', async (status, detail, kept) => {
  const fetcher = vi.fn().mockResolvedValueOnce(new Response(JSON.stringify(session)))
    .mockResolvedValue(new Response(JSON.stringify({ detail }), { status }));
  vi.stubGlobal('fetch', fetcher);
  let again: () => Promise<void> = async () => undefined;
  function Refresh() { again = useSession().refresh; return null; }
  render(<SessionProvider><Status /><Refresh /></SessionProvider>);
  await screen.findByText('test-csrf');
  await act(async () => { await again(); });
  expect(screen.queryByText('test-csrf') !== null).toBe(kept);
});
