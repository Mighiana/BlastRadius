import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { AnalysisForm } from './AnalysisForm';
import { queued } from '../test/fixtures';

const example = {
  scenario_id: 'public_ssh',
  title: 'Public SSH exposure',
  before_files: { 'main.tf': 'resource "aws_security_group" "web" {}' },
  after_files: { 'main.tf': 'resource "aws_security_group" "web" { ingress {} }' },
};

describe('AnalysisForm public example loader', () => {
  it('loads the public SSH fixture into both editors without submitting', async () => {
    const fetcher = vi.fn(async (url: string) => {
      expect(url).toBe('/api/demo/public_ssh/files');
      return new Response(JSON.stringify(example));
    });
    vi.stubGlobal('fetch', fetcher);
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Load an example' }));

    expect(await screen.findByLabelText('Before (current files) HCL')).toHaveValue(example.before_files['main.tf']);
    expect(screen.getByLabelText('After (your change) HCL')).toHaveValue(example.after_files['main.tf']);
    expect(screen.getByLabelText('Before label')).toHaveValue('example-baseline');
    expect(screen.getByLabelText('After label')).toHaveValue('example-public-ssh');
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it('gives back what the example replaced', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(example))));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);
    await user.click(screen.getAllByRole('button', { name: 'Or paste Terraform into a new main.tf' })[0]!);
    await user.type(screen.getByLabelText('Before (current files) HCL'), 'my own text');
    await user.clear(screen.getByLabelText('After label'));
    await user.type(screen.getByLabelText('After label'), 'my label');
    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    expect(await screen.findByLabelText('Before (current files) HCL')).toHaveValue(example.before_files['main.tf']);
    await user.click(screen.getByRole('button', { name: 'Put my input back' }));
    expect(screen.getByLabelText('Before (current files) HCL')).toHaveValue('my own text');
    expect(screen.queryByLabelText('After (your change) HCL')).toBeNull();
    expect(screen.getByLabelText('After label')).toHaveValue('my label');
    expect(screen.queryByRole('button', { name: 'Put my input back' })).toBeNull();
  });

  it('gives back labels and the plan view', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(example))));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: 'Plan JSON' }));
    await user.clear(screen.getByLabelText('Before label'));
    await user.type(screen.getByLabelText('Before label'), 'release 7');
    fireEvent.change(document.getElementById('terraform-plan')!, { target: { value: '{"first": 1}' } });
    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    await screen.findByRole('button', { name: 'Put my input back' });
    await user.click(screen.getByRole('button', { name: 'Plan JSON' }));
    fireEvent.change(document.getElementById('terraform-plan')!, { target: { value: '{"second": 2}' } });
    await user.click(screen.getByRole('button', { name: 'Put my input back' }));
    expect(screen.getByRole('button', { name: 'Plan JSON' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByLabelText('Before label')).toHaveValue('release 7');
    expect(document.getElementById('terraform-plan')).toHaveValue('{"second": 2}');   // the example never touches it
  });

  it('gives back every replaced input, the newest first, also after sending', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/analyses' ? queued : example))));
    const user = userEvent.setup();
    const onSubmitted = vi.fn();
    render(<AnalysisForm projectId="project" onSubmitted={onSubmitted} />);
    await user.click(screen.getAllByRole('button', { name: 'Or paste Terraform into a new main.tf' })[0]!);
    await user.type(screen.getByLabelText('Before (current files) HCL'), 'my own text');
    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    await user.type(await screen.findByLabelText('After (your change) HCL'), '# edited');
    await user.type(screen.getByLabelText('After label'), ' two');
    await user.click(await screen.findByRole('button', { name: 'Load an example' }));
    await waitFor(() => expect(screen.getByLabelText('After label')).not.toHaveValue('example-public-ssh two'));
    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    await waitFor(() => expect(onSubmitted).toHaveBeenCalledTimes(1));
    await user.click(await screen.findByRole('button', { name: 'Put my input back' }));
    expect((screen.getByLabelText('After (your change) HCL') as HTMLTextAreaElement).value).toContain('# edited');
    await user.click(screen.getByRole('button', { name: 'Put my input back' }));
    expect(screen.getByLabelText('Before (current files) HCL')).toHaveValue('my own text');
    expect(screen.queryByRole('button', { name: 'Put my input back' })).toBeNull();
  });

  it('gives back the names of an example with one changed label', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(example))));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    const label = await screen.findByLabelText('After label');
    await waitFor(() => expect(label).toHaveValue('example-public-ssh'));
    await user.clear(label); await user.type(label, 'mine');
    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    await user.click(await screen.findByRole('button', { name: 'Put my input back' }));
    expect(screen.getByLabelText('After label')).toHaveValue('mine');
    expect(screen.getByLabelText('Before label')).toHaveValue('example-baseline');
  });

  it('sends and replaces nothing while files are being read', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(example))));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);
    let finish: (text: string) => void = () => {};
    const slow = new File(['x'], 'main.tf');
    slow.text = () => new Promise(resolve => { finish = resolve; });
    await user.upload(screen.getByLabelText('Before (current files) Terraform files'), slow);
    expect(screen.getByRole('button', { name: 'Analyze change' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Reading…' })).toBeDisabled();
    finish('resource "aws_vpc" "v" {}');
    expect(await screen.findByLabelText('Before (current files) HCL')).toHaveValue('resource "aws_vpc" "v" {}');
    expect(screen.getByRole('button', { name: 'Analyze change' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Load an example' })).toBeEnabled();
  });

  it('offers nothing to put back when only the example was there', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(example))));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);
    for (let n = 0; n < 2; n += 1) {
      await user.click(await screen.findByRole('button', { name: 'Load an example' }));
      await screen.findByLabelText('Before (current files) HCL');
    }
    expect(screen.queryByRole('button', { name: 'Put my input back' })).toBeNull();
  });

  it('renames the check when the example is edited, but keeps a typed name', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(example))));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    await user.type(await screen.findByLabelText('After (your change) HCL'), '# edited');
    expect(screen.getByLabelText('After label')).toHaveValue('aws_security_group.web changed');
    await user.clear(screen.getByLabelText('After label'));
    await user.type(screen.getByLabelText('After label'), 'my check');
    await user.type(screen.getByLabelText('After (your change) HCL'), '# again');
    expect(screen.getByLabelText('After label')).toHaveValue('my check');
  });

  it('shows an API error and leaves editors empty when the example is unavailable', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ detail: 'not_found' }), { status: 404 })));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Load an example' }));

    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('This item is unavailable'));
    expect(screen.queryByLabelText('Before (current files) HCL')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('After (your change) HCL')).not.toBeInTheDocument();
  });

  it('shows a non-blocking notice without resource/module/data blocks and accepts data blocks', async () => {
    const empty = { ...example, before_files: { 'main.tf': 'variable "region" {}' }, after_files: { 'main.tf': '# nothing' } };
    const fetcher = vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/analyses' ? queued : empty), { status: url === '/api/analyses' ? 201 : 200 }));
    vi.stubGlobal('fetch', fetcher);
    const onSubmitted = vi.fn();
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={onSubmitted} />);
    expect(screen.queryByRole('status')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    expect(await screen.findByRole('status')).toHaveTextContent(/No resource, module, or data block/);
    expect(screen.getByRole('button', { name: 'Analyze change' })).toBeEnabled();

    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    await waitFor(() => expect(onSubmitted).toHaveBeenCalledTimes(1));

    await user.type(screen.getByLabelText('After (your change) HCL'), '{enter}data "aws_iam_policy_document" "p" {{}');
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('keeps Analyze change enabled on an empty Plan JSON tab and explains what is missing on click', async () => {
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Plan JSON' }));
    const submit = screen.getByRole('button', { name: 'Analyze change' });
    expect(submit).toBeEnabled();

    await user.click(submit);
    expect(await screen.findByRole('alert')).toHaveTextContent('Choose or paste a Terraform plan JSON file first.');
  });

  it('warns on identical sides and offers Analyze anyway', async () => {
    const same = { ...example, after_files: example.before_files };
    const fetcher = vi.fn(async (url: string) => new Response(JSON.stringify(url === '/api/analyses' ? queued : same), { status: url === '/api/analyses' ? 201 : 200 }));
    vi.stubGlobal('fetch', fetcher);
    const onSubmitted = vi.fn();
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={onSubmitted} />);

    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Both sides are identical');
    expect(screen.getByRole('button', { name: 'Analyze change' })).toBeDisabled();

    await user.clear(screen.getByLabelText('After label'));
    await user.click(screen.getByRole('button', { name: 'Analyze anyway' }));
    expect(fetcher).toHaveBeenCalledTimes(1);   // the empty label stops it, as it stops the other button
    await user.type(screen.getByLabelText('After label'), 'same');
    await user.click(screen.getByRole('button', { name: 'Analyze anyway' }));
    await waitFor(() => expect(onSubmitted).toHaveBeenCalledTimes(1));
  });

  it('clears the missing-files error once files are uploaded to the empty side', async () => {
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);

    const file = new File(['resource "aws_vpc" "v" {}'], 'main.tf', { type: 'text/plain' });
    file.text = async () => 'resource "aws_vpc" "v" {}';
    await user.upload(screen.getByLabelText('After (your change) Terraform files'), file);
    await user.click(screen.getByRole('button', { name: 'Analyze change' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('To test one edit, upload the same files to both sides');

    await user.upload(screen.getByLabelText('Before (current files) Terraform files'), file);
    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
  });
});
