import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import type { Role } from '../api';
import { SessionProvider } from '../session';
import { account, queued } from '../test/fixtures';
import { Approvals } from './Approvals';

const approval = { id: 'a1', analysis_id: 'job', approved_by: { id: 'someone', name: 'Dana' }, reason: 'Test network only', decision: 'BLOCK CHANGE', candidate_sha: null, created_at: 10 };
function mount(role: Role, answers: object[], post = () => new Response(JSON.stringify({ approval }), { status: 201 })) {
  const fetcher = vi.fn(async (url: string, options?: RequestInit) => {
    if (url === '/api/me') return new Response(JSON.stringify({ ...account, organizations: [{ ...account.organizations[0]!, id: queued.organization_id, role }] }));
    if (options?.method === 'POST') return post();
    return new Response(JSON.stringify({ approvals: answers.length > 1 ? answers.shift() : answers[0] }));
  });
  vi.stubGlobal('fetch', fetcher);
  render(<MemoryRouter><SessionProvider><Approvals job={queued} /></SessionProvider></MemoryRouter>);
  return fetcher;
}

it('saves the reason of an owner and shows it', async () => {
  const user = userEvent.setup();
  const fetcher = mount('owner', [[], [approval]]);
  expect(await screen.findByText('Nobody has approved it yet.')).toBeVisible();
  const button = await screen.findByRole('button', { name: 'Approve and save the reason' });
  expect(button).toBeDisabled();
  await user.type(screen.getByLabelText('Why is this change acceptable?'), '  Test network{enter}only ');
  await user.click(button);
  expect(await screen.findByText('Dana')).toBeVisible();
  expect(screen.getByText('Test network only')).toBeVisible();
  expect(fetcher).toHaveBeenCalledWith(`/api/analyses/${queued.id}/approvals`, expect.objectContaining({ method: 'POST', body: JSON.stringify({ reason: 'Test network only' }) }));
});
it.each(['developer', 'viewer'] as const)('lets a %s read but not approve', async role => {
  mount(role, [[{ ...approval, approved_by: { id: 'gone', name: null } }]]);
  expect(await screen.findByText('Name not available')).toBeVisible();
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
});
it('keeps the text when saving fails', async () => {
  const user = userEvent.setup();
  mount('admin', [[]], () => new Response(JSON.stringify({ detail: 'already_approved' }), { status: 409 }));
  await user.type(await screen.findByLabelText('Why is this change acceptable?'), 'Another reason');
  await user.click(screen.getByRole('button', { name: 'Approve and save the reason' }));
  await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('The first reason stays'));
  expect(screen.getByLabelText('Why is this change acceptable?')).toHaveValue('Another reason');
});
