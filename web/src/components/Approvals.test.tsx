import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import type { Job, Role } from '../api';
import { SessionProvider } from '../session';
import { account, queued, safe } from '../test/fixtures';
import { Approvals } from './Approvals';

const approval = { id: 'a1', analysis_id: 'job', approved_by: { id: 'someone', name: 'Dana' }, reason: 'Test network only', decision: 'BLOCK CHANGE', candidate_sha: null, created_at: 10 };
const safeJob: Job = { ...queued, status: 'succeeded', result: safe };
function mount(role: Role, answers: object[], post = () => new Response(JSON.stringify({ approval }), { status: 201 }), job: Job = queued) {
  const fetcher = vi.fn(async (url: string, options?: RequestInit) => {
    if (url === '/api/me') return new Response(JSON.stringify({ ...account, organizations: [{ ...account.organizations[0]!, id: queued.organization_id, role }] }));
    if (options?.method === 'POST') return post();
    return new Response(JSON.stringify({ approvals: answers.length > 1 ? answers.shift() : answers[0] }));
  });
  vi.stubGlobal('fetch', fetcher);
  render(<MemoryRouter><SessionProvider><Approvals job={job} /></SessionProvider></MemoryRouter>);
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
it('shows the approval of somebody who was faster', async () => {
  const user = userEvent.setup();
  mount('admin', [[], [approval]], () => new Response(JSON.stringify({ detail: 'approval_limit_reached' }), { status: 409 }));
  await user.type(await screen.findByLabelText('Why is this change acceptable?'), 'Mine');
  await user.click(screen.getByRole('button', { name: 'Approve and save the reason' }));
  expect(await screen.findByText('Dana')).toBeVisible();
  expect(screen.getByRole('alert')).toHaveTextContent('already has 20 approvals');
});
it('offers no form when no more approvals are kept', async () => {
  mount('owner', [Array.from({ length: 20 }, (_, i) => ({ ...approval, id: `a${i}` }))]);
  expect(await screen.findByText(/This check has 20 approvals/)).toBeVisible();
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
});
it.each(['...', '\u3164'])('needs a word in the reason, not %j', async text => {
  const user = userEvent.setup();
  mount('owner', [[]]);
  await user.type(await screen.findByLabelText('Why is this change acceptable?'), text);
  expect(screen.getByRole('button', { name: 'Approve and save the reason' })).toBeDisabled();
});
it('keeps earlier approvals readable when the result is now SAFE, without a form', async () => {
  mount('owner', [[approval]], undefined, safeJob);
  expect(await screen.findByText('Test network only')).toBeVisible();
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
});
it('says nothing about approvals for a SAFE result that never had one', async () => {
  const fetcher = mount('owner', [[]], undefined, safeJob);
  await waitFor(() => expect(fetcher).toHaveBeenCalledWith(`/api/analyses/${queued.id}/approvals`, expect.anything()));
  expect(screen.queryByText('Who approved this change')).not.toBeInTheDocument();
});
it('says that the approvals of a SAFE result could not be read', async () => {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => url === '/api/me'
    ? new Response(JSON.stringify(account)) : new Response('{}', { status: 500 })));
  render(<MemoryRouter><SessionProvider><Approvals job={safeJob} /></SessionProvider></MemoryRouter>);
  expect(await screen.findByRole('alert')).toBeVisible();
  expect(screen.queryByText(/Nobody has approved/)).not.toBeInTheDocument();
});
it('counts characters as the server does', async () => {
  mount('owner', [[]]);
  const field = await screen.findByLabelText('Why is this change acceptable?');
  const button = await screen.findByRole('button', { name: 'Approve and save the reason' });
  fireEvent.change(field, { target: { value: `  ${'𐐀'.repeat(500)}  ` } });
  expect(button).toBeEnabled();
  expect(screen.getByText('500 of 500 characters')).toBeVisible();
  fireEvent.change(field, { target: { value: 'a'.repeat(501) } });
  expect(button).toBeDisabled();
  expect(screen.getByText('501 of 500 characters. Please shorten it.')).toBeVisible();
});
it('names the commit that was approved', async () => {
  mount('viewer', [[{ ...approval, candidate_sha: 'abcdef1234567' }]]);
  expect(await screen.findByText('abcdef1')).toBeVisible();
});
