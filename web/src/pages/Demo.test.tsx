import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import Demo from './Demo';
import { risky, safe } from '../test/fixtures';

describe('real API demo transitions', () => {
  it('opens on risky, then requests safe, risky and remediated reports rather than deriving results in the browser', async () => {
    const urls: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      urls.push(url);
      const body = url.endsWith('/scenarios') ? { scenarios: [{ id: 'public_ssh', title: 'Public SSH exposure', root_cause: 'network', change: 'CIDR widens', stages: ['safe', 'risky', 'remediated'] }] } : url.includes('stage=risky') ? risky : url.includes('stage=safe') ? { ...safe, demo: { scenario_id: 'public_ssh', stage: 'safe', remediation_kind: 'supported_patch', note: '' } } : safe;
      return new Response(JSON.stringify(body));
    }));
    const user = userEvent.setup();
    render(<MemoryRouter><Demo /></MemoryRouter>);
    expect(await screen.findByText('BLOCK CHANGE')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Apply the fix' }));
    expect(await screen.findByText('SAFE TO MERGE')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Undo' }));
    expect(await screen.findByText('BLOCK CHANGE')).toBeVisible();
    await user.click(screen.getByRole('radio', { name: 'Before' }));
    expect(await screen.findByText('BASELINE')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Show risky change' }));
    expect(await screen.findByText('BLOCK CHANGE')).toBeVisible();
    expect(urls.filter(url => url.endsWith('stage=risky'))).toHaveLength(1);
    expect(urls).toContain('/api/demo/public_ssh?stage=safe');
    expect(urls).toContain('/api/demo/public_ssh?stage=risky');
    expect(urls).toContain('/api/demo/public_ssh?stage=remediated');
  });
  it('shows a useful error instead of fake results if the engine API is unavailable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Network error')));
    render(<MemoryRouter><Demo /></MemoryRouter>);
    await waitFor(() => expect(screen.getAllByRole('alert')).toHaveLength(2));
    expect(screen.queryByLabelText('Analysis decision')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Apply the fix' })).not.toBeInTheDocument();
  });
  it('waits for the engine while it prepares the examples after a restart', async () => {
    let calls = 0;
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url.endsWith('/scenarios')) return new Response(JSON.stringify({ scenarios: [] }));
      return calls++ ? new Response(JSON.stringify(risky)) : new Response(JSON.stringify({ detail: 'demos_warming' }), { status: 503 });
    }));
    render(<MemoryRouter><Demo /></MemoryRouter>);
    expect(await screen.findByText('BLOCK CHANGE', {}, { timeout: 4000 })).toBeVisible();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
  it('moves between stages with the arrow keys', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url.endsWith('/scenarios') ? { scenarios: [] } : url.includes('risky') ? risky : safe))));
    const user = userEvent.setup();
    render(<MemoryRouter><Demo /></MemoryRouter>);
    await screen.findByText('BLOCK CHANGE');
    screen.getByRole('radio', { name: 'Risky change' }).focus();
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('radio', { name: 'After the fix' })).toHaveFocus();
    expect(screen.getByRole('radio', { name: 'After the fix' })).toBeChecked();
  });
});
