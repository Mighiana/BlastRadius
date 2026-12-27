import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { SessionProvider } from '../session';
import type { Session } from '../api';
import { account, project, queued, session } from '../test/fixtures';
import Workspace from './Workspace';

const viewer: Session = {
  ...account, organizations: account.organizations.map(org => ({ ...org, role: 'viewer' })),
};
function mount(route = '/dashboard') {
  return render(<MemoryRouter initialEntries={[route]}><SessionProvider><Workspace /></SessionProvider></MemoryRouter>);
}
describe('workspace roles and polling', () => {
  it.each([session, viewer])('does not offer unusable onboarding or writes on an untrusted origin ($authenticated)', async current => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      ...current, auth: { ...current.auth, public_url: 'https://configured.example' },
    }))));
    mount();
    expect(await screen.findByRole('heading', { name: 'Workspace unavailable at this address' })).toBeVisible();
    expect(screen.getByRole('alert')).toHaveTextContent('BR_PUBLIC_URL');
    expect(screen.queryByRole('button', { name: /Create.*workspace|Create project|Analyze change/ })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Try the public demo' })).toHaveAttribute('href', '/demo');
  });
  it('selects the created workspace and scopes the first project to it', async () => {
    const user = userEvent.setup();
    const owner = { ...viewer, organizations: [{ ...viewer.organizations[0]!, role: 'owner' as const }] };
    const created = { ...owner.organizations[0]!, id: 'new-org', name: 'New workspace' };
    let current = owner;
    const fetcher = vi.fn(async (url: string, options?: RequestInit) => {
      if (url === '/api/organizations') {
        current = { ...owner, organizations: [...owner.organizations, created] };
        return new Response(JSON.stringify(created));
      }
      const body = url === '/api/me' ? current
        : url === '/api/projects' ? { ...project, organization_id: 'new-org' }
          : url.startsWith('/api/projects?') ? { projects: [] } : url === '/api/projects/project' ? { ...project, organization_id: 'new-org' } : { analyses: [], total: 0, limit: 50, offset: 0 };
      return new Response(JSON.stringify(body), { status: options?.method === 'POST' ? 201 : 200 });
    });
    vi.stubGlobal('fetch', fetcher);
    mount();
    await user.click(await screen.findByText('Create another workspace'));
    await user.type(screen.getByLabelText('Workspace name'), 'New workspace');
    await user.click(screen.getByRole('button', { name: 'Create workspace' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Workspace “New workspace” created');
    expect(screen.getByLabelText('Workspace', { exact: true })).toHaveValue('new-org');
    await user.type(screen.getByLabelText('Project name'), 'Infrastructure');
    await user.click(screen.getByRole('button', { name: 'Create project' }));
    await waitFor(() => expect(fetcher).toHaveBeenCalledWith('/api/projects', expect.objectContaining({
      body: JSON.stringify({ organization_id: 'new-org', name: 'Infrastructure' }),
    })));
  });
  it('keeps a viewer read-only instead of presenting unusable mutation controls', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(
      url === '/api/me' ? viewer : url.startsWith('/api/projects?') ? { projects: [project] } : { analyses: [queued], total: 1, limit: 50, offset: 0 },
    ))));
    mount();
    expect(await screen.findByText(/Viewer access/)).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Create project' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Analyze change' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Delete analysis/ })).not.toBeInTheDocument();
    expect(await screen.findByRole('button', { name: /before → after/ })).toBeEnabled();
  });
  it('polls queued jobs to a sanitized failure without inventing a report', async () => {
    let polls = 0;
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      const body = url === '/api/me' ? viewer
        : url.startsWith('/api/projects?') ? { projects: [project] }
          : url === '/api/projects/project' ? project : url.startsWith('/api/projects/') ? { analyses: [queued], total: 1, limit: 50, offset: 0 }
            : ++polls === 1 ? queued : { ...queued, status: 'failed', error: '/home/operator/private/job.py Traceback' };
      return new Response(JSON.stringify(body));
    }));
    mount('/dashboard?project=project&analysis=job');
    expect(await screen.findByText(/Queued — waiting/)).toBeVisible();
    const selected = screen.getByLabelText('Selected analysis');
    // The focus moves in an effect, just after the text is shown.
    await waitFor(() => expect(selected).toHaveFocus());
    expect(selected.compareDocumentPosition(screen.getByRole('heading', { name: 'Analysis history' })) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('The analysis could not be completed.'), { timeout: 3000 });
    expect(polls).toBe(2);
    expect(screen.queryByLabelText('Analysis decision')).not.toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('Traceback');
  });
  it.each(['queued', 'running'])('removes stale %s progress when saving the outcome is unavailable', async status => {
    let polls = 0;
    let historyReads = 0;
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url === '/api/analyses/job' && ++polls > 1) {
        return new Response(JSON.stringify({ detail: 'analysis_persistence_failed' }), { status: 503 });
      }
      if (url.startsWith('/api/projects/project/analyses')) {
        historyReads++;
        if (polls > 1) return new Response(JSON.stringify({ detail: 'analysis_persistence_failed' }), { status: 503 });
        return new Response(JSON.stringify({ analyses: [{ ...queued, status }], total: 1, limit: 50, offset: 0 }));
      }
      const body = url === '/api/me' ? viewer
        : url.startsWith('/api/projects?') ? { projects: [project] }
          : url === '/api/projects/project' ? project : { ...queued, status };
      return new Response(JSON.stringify(body));
    }));
    mount('/dashboard?project=project&analysis=job');
    expect(await screen.findByText(status === 'queued' ? /Queued — waiting/ : /Analyzing Terraform/)).toBeVisible();
    await waitFor(() => {
      expect(screen.getAllByRole('alert')[0]).toHaveTextContent('Analysis incomplete:');
      expect(historyReads).toBeGreaterThan(1);
    }, { timeout: 3000 });
    expect(screen.queryByText(/Queued — waiting|Analyzing Terraform/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Analysis decision')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /before → after/ })).not.toBeInTheDocument();
    expect(polls).toBe(2);
  });
  it.each([1, 2])('starts a check that an update stopped again, but only once (%d interruptions)', async interruptions => {
    const user = userEvent.setup();
    const posts: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, options?: RequestInit) => {
      if (url === '/api/analyses') { posts.push(options?.body as string); return new Response(JSON.stringify({ ...queued, id: `job${posts.length}` }), { status: 201 }); }
      const number = Number(/^\/api\/analyses\/job(\d)$/.exec(url)?.[1]);
      if (number) return new Response(JSON.stringify({ ...queued, id: `job${number}`, ...(number <= interruptions ? { status: 'failed', error: 'server_restarted' } : {}) }));
      const body = url === '/api/me' ? { ...viewer, organizations: [{ ...viewer.organizations[0]!, role: 'owner' }] }
        : url.startsWith('/api/demo/') ? { scenario_id: 'public_ssh', title: 'Example', before_files: { 'main.tf': 'resource "a" "b" {}' }, after_files: { 'main.tf': 'resource "a" "c" {}' } }
          : url.startsWith('/api/projects?') ? { projects: [project] } : url === '/api/projects/project' ? project : { analyses: [], total: 0, limit: 50, offset: 0 };
      return new Response(JSON.stringify(body));
    }));
    mount();
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    await waitFor(() => expect(screen.getByLabelText('After (your change) HCL')).toBeVisible());
    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    expect(await screen.findByText(/we started the check again/)).toBeVisible();
    await screen.findByText(interruptions === 1 ? /Queued — waiting/ : /The service restarted during this check/);
    expect(posts).toHaveLength(2);
    expect(posts[1]).toBe(posts[0]);
  });
  it('starts each of five stopped checks again when it is opened', async () => {
    const user = userEvent.setup();
    const posts: string[] = [];
    let opened = 0;
    let updated = false;
    const names = ['first', 'second', 'third', 'fourth', 'fifth'];
    vi.stubGlobal('fetch', vi.fn(async (url: string, options?: RequestInit) => {
      if (url === '/api/analyses') { posts.push(options?.body as string); return new Response(JSON.stringify({ ...queued, id: `job${posts.length}` }), { status: 201 }); }
      const number = Number(/^\/api\/analyses\/job(\d+)$/.exec(url)?.[1]);
      if (number) opened = number;
      if (number) return new Response(JSON.stringify({ ...queued, id: `job${number}`, ...(updated && number <= 5 ? { status: 'failed', error: 'server_restarted' } : {}) }));
      const body = url === '/api/me' ? { ...viewer, organizations: [{ ...viewer.organizations[0]!, role: 'owner' }] }
        : url.startsWith('/api/demo/') ? { scenario_id: 'public_ssh', title: 'Example', before_files: { 'main.tf': 'resource "a" "b" {}' }, after_files: { 'main.tf': 'resource "a" "c" {}' } }
          : url.startsWith('/api/projects?') ? { projects: [project] } : url === '/api/projects/project' ? project
            : { analyses: names.slice(0, posts.length).map((name, i) => ({ ...queued, id: `job${i + 1}`, base_label: name })), total: 5, limit: 50, offset: 0 };
      return new Response(JSON.stringify(body));
    }));
    mount();
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    const after = screen.getByLabelText('After (your change) HCL');
    await waitFor(() => expect(after).toBeVisible());
    for (let n = 1; n <= 5; n++) {
      const button = await screen.findByRole('button', { name: 'Analyze change' });
      await waitFor(() => expect(button).toBeEnabled());   // the check before this one is sent
      await user.type(after, 'x');
      expect(after).toHaveDisplayValue(new RegExp(`${'x'.repeat(n)}$`));
      await user.click(button);
      await waitFor(() => expect(posts).toHaveLength(n));
      await waitFor(() => expect(opened).toBe(n));
    }
    expect(new Set(posts).size).toBe(5);
    updated = true;
    for (let n = 5; n >= 1; n--) {
      if (n < 5) await user.click(await screen.findByRole('button', { name: new RegExp(`${names[n - 1]} →`) }));
      await waitFor(() => expect(posts).toHaveLength(11 - n), { timeout: 3000 });
      expect(posts[10 - n]).toBe(posts[n - 1]);
      await waitFor(() => expect(opened).toBe(11 - n));   // else the next click comes before the new check is open
    }
  }, 15000);
  it.each(['writes the next check', 'removed the file again', 'sent it with Enter'])('leaves the cursor only with a person who writes: %s', async (what) => {
    const user = userEvent.setup();
    let release: (() => void) | undefined;
    vi.stubGlobal('fetch', vi.fn(async (url: string, options?: RequestInit) => {
      if (url === '/api/analyses/job') await new Promise<void>(resolve => { release = resolve; });
      const body = url === '/api/me' ? { ...viewer, organizations: [{ ...viewer.organizations[0]!, role: 'owner' }] }
        : url.startsWith('/api/demo/') ? { scenario_id: 'public_ssh', title: 'Example', before_files: { 'main.tf': 'resource "a" "b" {}' }, after_files: { 'main.tf': 'resource "a" "c" {}' } }
          : url.startsWith('/api/projects?') ? { projects: [project] } : url === '/api/projects/project' ? project
            : url.startsWith('/api/analyses') ? queued : { analyses: [queued], total: 1, limit: 50, offset: 0 };
      return new Response(JSON.stringify(body), { status: options?.method === 'POST' ? 201 : 200 });
    }));
    mount();
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    const after = screen.getByLabelText('After (your change) HCL');
    await waitFor(() => expect(after).toBeVisible());
    if (what === 'sent it with Enter') await user.type(screen.getByLabelText('Before label'), '{Enter}');
    else await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    await waitFor(() => expect(release).toBeDefined());   // the result is open and asks for its state
    await waitFor(() => expect(after).toBeEnabled());
    if (what !== 'sent it with Enter') await user.type(after, 'x');
    if (what === 'removed the file again') fireEvent.click(screen.getByRole('button', { name: 'Remove main.tf from After (your change)' }));
    release!();
    expect(await screen.findByText(/Queued — waiting/)).toBeVisible();
    if (what !== 'writes the next check') { await waitFor(() => expect(screen.getByLabelText('Selected analysis')).toHaveFocus()); return; }
    await user.keyboard('y');
    expect(after).toHaveDisplayValue('resource "a" "c" {}xy');
  });
  it('does not pull a person back who left while the check was sent again', async () => {
    const user = userEvent.setup();
    let release: () => void = () => undefined;
    const aborted: boolean[] = [];
    let posts = 0;
    vi.stubGlobal('fetch', vi.fn(async (url: string, options?: RequestInit) => {
      if (url === '/api/analyses' && ++posts === 2) {
        await new Promise<void>(resolve => { release = resolve; });
        aborted.push(options?.signal?.aborted ?? false);
        return new Response(JSON.stringify({ ...queued, id: 'job2' }), { status: 201 });
      }
      const body = url === '/api/analyses' ? { ...queued, id: 'job1' } : url === '/api/analyses/job1' ? { ...queued, id: 'job1', status: 'failed', error: 'server_restarted' }
        : url === '/api/me' ? { ...viewer, organizations: [{ ...viewer.organizations[0]!, role: 'owner' }] }
          : url.startsWith('/api/demo/') ? { scenario_id: 'public_ssh', title: 'Example', before_files: { 'main.tf': 'resource "a" "b" {}' }, after_files: { 'main.tf': 'resource "a" "c" {}' } }
            : url.startsWith('/api/projects?') ? { projects: [project] } : url === '/api/projects/project' ? project : { analyses: [], total: 0, limit: 50, offset: 0 };
      return new Response(JSON.stringify(body));
    }));
    mount();
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    await waitFor(() => expect(screen.getByLabelText('After (your change) HCL')).toBeVisible());
    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    await waitFor(() => expect(posts).toBe(2));
    await user.click(screen.getByRole('button', { name: project.name }));
    release();
    await waitFor(() => expect(aborted).toEqual([true]));
    expect(screen.queryByLabelText('Selected analysis')).not.toBeInTheDocument();
    expect(screen.queryByText(/we started the check again/)).not.toBeInTheDocument();
  });
});

const reply = (body: unknown, status = 200) => new Response(status === 204 ? null : JSON.stringify(body), { status });
const historyPage = { analyses: [], total: 0, limit: 50, offset: 0 };

describe('the first check without a project', () => {
  /** A small server: it holds the project once it is made, and refuses the first `refusals` checks. */
  function server(role: 'owner' | 'developer' = 'owner', refusals = 0, wait: { project?: Promise<void>; list?: () => Promise<void> } = {}) {
    const made: string[] = [], checks: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, options?: RequestInit) => {
      if (url === '/api/projects') { made.push(options?.body as string); await wait.project; return reply({ ...project, name: 'My first project' }, 201); }
      if (url === '/api/analyses') {
        checks.push(options?.body as string);
        return checks.length <= refusals ? reply({ detail: 'job_capacity_exceeded' }, 429) : reply(queued, 202);
      }
      if (url === '/api/me') return reply({ ...account, organizations: [{ ...account.organizations[0]!, role }] });
      if (url.startsWith('/api/demo/')) return reply({ scenario_id: 'public_ssh', title: 'Example', before_files: { 'main.tf': 'resource "a" "b" {}' }, after_files: { 'main.tf': 'resource "a" "c" {}' } });
      if (url.startsWith('/api/projects?')) { await wait.list?.(); return reply({ projects: made.length ? [{ ...project, name: 'My first project' }] : [] }); }
      if (url === '/api/analyses/job') return reply(queued);
      return reply(historyPage);
    }));
    return { made, checks };
  }
  it('makes one project, keeps the files when the check is refused, and sends them again', async () => {
    const user = userEvent.setup();
    const { made, checks } = server('owner', 1);
    mount();
    expect(await screen.findByText(/also creates a project named “My first project”/)).toBeVisible();
    expect(made).toHaveLength(0);
    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    await waitFor(() => expect(screen.getByLabelText('After (your change) HCL')).toBeVisible());
    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Too many requests|busy|queue|full/i);
    await screen.findByRole('heading', { name: 'Analysis history' });   // the project is here now
    expect(screen.getByLabelText('After (your change) HCL')).toHaveValue('resource "a" "c" {}');
    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    expect(await screen.findByText(/Queued — waiting/)).toBeVisible();
    expect(made).toEqual([JSON.stringify({ organization_id: 'org', name: 'My first project' })]);
    expect(checks.map(body => (JSON.parse(body) as { project_id: string }).project_id)).toEqual(['project', 'project']);
    expect(screen.getByLabelText('After (your change) HCL')).toHaveValue('resource "a" "c" {}');
  });
  it('makes no project for an input that cannot be sent', async () => {
    const user = userEvent.setup();
    const { made, checks } = server();
    mount();
    await user.click(await screen.findByRole('button', { name: 'Plan JSON' }));
    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Choose or paste a Terraform plan JSON file first.');
    expect([...made, ...checks]).toEqual([]);
  });
  it('keeps the files when a project is made with an own name first', async () => {
    const user = userEvent.setup();
    const { made } = server();
    mount();
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    await waitFor(() => expect(screen.getByLabelText('After (your change) HCL')).toBeVisible());
    await user.type(screen.getByLabelText('Project name'), 'Payments');
    await user.click(screen.getByRole('button', { name: 'Create project' }));
    await screen.findByRole('heading', { name: 'Analysis history' });
    expect(made).toHaveLength(1);
    expect(screen.getByLabelText('After (your change) HCL')).toHaveValue('resource "a" "c" {}');
    expect(screen.queryByText(/also creates a project/)).not.toBeInTheDocument();
  });
  it('makes one project when both buttons are used quickly', async () => {
    const user = userEvent.setup();
    let finish = () => {};
    const { made, checks } = server('owner', 0, { project: new Promise(resolve => { finish = resolve; }) });
    mount();
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    await waitFor(() => expect(screen.getByLabelText('After (your change) HCL')).toBeVisible());
    await user.type(screen.getByLabelText('Project name'), 'Payments');
    await user.click(screen.getByRole('button', { name: 'Create project' }));
    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    expect(screen.getByRole('button', { name: 'Create project' })).toBeDisabled();
    finish();
    await waitFor(() => expect(checks).toHaveLength(1));
    expect(made).toEqual([JSON.stringify({ organization_id: 'org', name: 'Payments' })]);
    expect((JSON.parse(checks[0]!) as { project_id: string }).project_id).toBe('project');
  });
  it.each(['empty', 'one project'])('keeps the files and waits while the list is read again (%s)', async before => {
    const user = userEvent.setup();
    let gate: Promise<void> = Promise.resolve(), open = () => {};
    const { made, checks } = server('owner', 0, { list: () => gate });
    if (before !== 'empty') made.push('earlier');
    mount();
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    await waitFor(() => expect(screen.getByLabelText('After (your change) HCL')).toBeVisible());
    gate = new Promise(resolve => { open = resolve; });
    await user.click(screen.getByRole('button', { name: 'Refresh projects' }));
    const button = await screen.findByRole('button', { name: 'Loading projects…' });
    expect(button).toBeDisabled();
    expect(screen.queryByText(/also creates a project/)).not.toBeInTheDocument();
    open();
    await user.click(await screen.findByRole('button', { name: 'Analyze change' }));
    await waitFor(() => expect(checks).toHaveLength(1));
    expect((JSON.parse(checks[0]!) as { project_id: string; after_files: unknown })).toMatchObject({ project_id: 'project', after_files: { 'main.tf': 'resource "a" "c" {}' } });
    expect(made).toHaveLength(1);
  });
  it('makes one project when the list comes back empty before the project is ready', async () => {
    const user = userEvent.setup();
    let finish = () => {};
    const { made, checks } = server('owner', 0, { project: new Promise(resolve => { finish = resolve; }) });
    // The first answer of the refreshed list does not know the project yet.
    const answer = vi.mocked(fetch).getMockImplementation()!;
    let ready = false;
    vi.mocked(fetch).mockImplementation(async (url, options) => (typeof url === 'string' && url.startsWith('/api/projects?') && !ready ? reply({ projects: [] }) : answer(url, options)));
    mount();
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    await waitFor(() => expect(screen.getByLabelText('After (your change) HCL')).toBeVisible());
    await user.type(screen.getByLabelText('Project name'), 'Payments');
    await user.click(screen.getByRole('button', { name: 'Create project' }));
    await user.click(screen.getByRole('button', { name: 'Refresh projects' }));
    await user.click(await screen.findByRole('button', { name: 'Analyze change' }));
    ready = true; finish();
    await waitFor(() => expect(checks).toHaveLength(1));
    expect(made).toHaveLength(1);
  });
  it('shows no form for an archived project, also while the list is read again', async () => {
    const user = userEvent.setup();
    let gate: Promise<void> = Promise.resolve();
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url === '/api/me') return reply(account);
      if (url.startsWith('/api/projects?')) { await gate; return reply({ projects: [{ ...project, archived_at: 2 }] }); }
      return reply(historyPage);
    }));
    mount();
    expect(await screen.findByText(/This project is archived/)).toBeVisible();
    gate = new Promise(() => {});
    await user.click(screen.getByRole('button', { name: 'Refresh projects' }));
    expect(await screen.findByText('Loading projects…')).toBeVisible();
    expect(screen.queryByRole('heading', { name: 'New check' })).not.toBeInTheDocument();
  });
  it('makes no project for a label of spaces', async () => {
    const user = userEvent.setup();
    const { made, checks } = server();
    mount();
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    await waitFor(() => expect(screen.getByLabelText('After (your change) HCL')).toBeVisible());
    await user.clear(screen.getByLabelText('Before label'));
    await user.type(screen.getByLabelText('Before label'), '  ');
    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Give both sides a label.');
    expect([...made, ...checks]).toEqual([]);
  });
  it('offers no upload to someone who may not create the project', async () => {
    server('developer');
    mount();
    expect(await screen.findByText(/An owner or admin creates the first project\. Then you can add/)).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Analyze change' })).not.toBeInTheDocument();
  });
});

describe('deleting an opened result', () => {
  const failed = { ...queued, status: 'failed', error: 'analysis_failed' };
  function open(role: 'owner' | 'viewer') {
    const deleted: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, options?: RequestInit) => {
      if (options?.method === 'DELETE') { deleted.push(url); return reply(null, 204); }
      if (url === '/api/me') return reply({ ...account, organizations: [{ ...account.organizations[0]!, role }] });
      if (url.startsWith('/api/projects?')) return reply({ projects: [project] });
      if (url === '/api/analyses/job') return reply(failed);
      return reply(historyPage);
    }));
    mount('/dashboard?organization=org&project=project&analysis=job');
    return deleted;
  }
  it('asks once, deletes, and says so', async () => {
    const user = userEvent.setup();
    const deleted = open('owner');
    await user.click(await screen.findByRole('button', { name: 'Delete this result' }));
    expect(deleted).toEqual([]);
    await user.click(screen.getByRole('button', { name: 'Keep it' }));
    expect(screen.getByRole('button', { name: 'Delete this result' })).toHaveFocus();
    await user.click(screen.getByRole('button', { name: 'Delete this result' }));
    await user.click(screen.getByRole('button', { name: 'Yes, delete it' }));
    expect(await screen.findByText('The result was deleted.')).toBeVisible();
    expect(deleted).toEqual(['/api/analyses/job']);
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Analysis result' })).not.toBeInTheDocument());
  });
  it.each(['result', 'history'])('does not pull a person back who went to another workspace meanwhile (%s)', async place => {
    const user = userEvent.setup();
    let finish = () => {};
    const gone = new Promise<void>(resolve => { finish = resolve; });
    const answered = vi.fn();
    vi.stubGlobal('fetch', vi.fn(async (url: string, options?: RequestInit) => {
      if (options?.method === 'DELETE') { await gone; answered(); return reply(null, 204); }
      if (url === '/api/me') return reply({ ...account, organizations: [account.organizations[0]!, { ...account.organizations[0]!, id: 'other', name: 'Other' }] });
      if (url.startsWith('/api/projects?')) return reply({ projects: url.includes('=other') ? [{ ...project, id: 'theirs', organization_id: 'other', name: 'Theirs' }] : [project] });
      if (url === '/api/analyses/job') return reply(failed);
      return reply(url.startsWith('/api/projects/project/') ? { ...historyPage, analyses: [failed], total: 1 } : historyPage);
    }));
    mount('/dashboard?organization=org&project=project&analysis=job');
    await user.click(await screen.findByRole('button', { name: place === 'result' ? 'Delete this result' : /^Delete analysis/ }));
    await user.click(screen.getByRole('button', { name: place === 'result' ? 'Yes, delete it' : 'Confirm delete' }));
    await user.selectOptions(screen.getByLabelText('Workspace', { exact: true }), 'other');
    expect(await screen.findByRole('button', { name: 'Theirs' })).toBeVisible();
    finish();
    await waitFor(() => expect(answered).toHaveBeenCalled());
    await new Promise(resolve => setTimeout(resolve, 50));
    expect(screen.getByLabelText('Workspace', { exact: true })).toHaveValue('other');
    expect(screen.getByRole('button', { name: 'Theirs' })).toBeVisible();
    expect(screen.queryByText('The result was deleted.')).not.toBeInTheDocument();
  });
  it('is not offered to a viewer', async () => {
    open('viewer');
    await screen.findByRole('heading', { name: 'Analysis result' });
    await screen.findByRole('heading', { name: 'Analysis history' });
    expect(screen.queryByRole('button', { name: 'Delete this result' })).not.toBeInTheDocument();
  });
});
