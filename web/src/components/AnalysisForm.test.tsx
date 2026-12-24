import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { AnalysisForm } from './AnalysisForm';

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

    expect(await screen.findByLabelText('Baseline HCL')).toHaveValue(example.before_files['main.tf']);
    expect(screen.getByLabelText('Candidate HCL')).toHaveValue(example.after_files['main.tf']);
    expect(screen.getByLabelText('Baseline label')).toHaveValue('example-baseline');
    expect(screen.getByLabelText('Candidate label')).toHaveValue('example-public-ssh');
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it('renames the check when the example is edited, but keeps a typed name', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(example))));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);
    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    await user.type(await screen.findByLabelText('Candidate HCL'), '# edited');
    expect(screen.getByLabelText('Candidate label')).toHaveValue('aws_security_group.web changed');
    await user.clear(screen.getByLabelText('Candidate label'));
    await user.type(screen.getByLabelText('Candidate label'), 'my check');
    await user.type(screen.getByLabelText('Candidate HCL'), '# again');
    expect(screen.getByLabelText('Candidate label')).toHaveValue('my check');
  });

  it('shows an API error and leaves editors empty when the example is unavailable', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ detail: 'not_found' }), { status: 404 })));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Load an example' }));

    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('This item is unavailable'));
    expect(screen.queryByLabelText('Baseline HCL')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Candidate HCL')).not.toBeInTheDocument();
  });

  it('warns before submitting when neither version has a resource or module block', async () => {
    const empty = { ...example, before_files: { 'main.tf': 'variable "region" {}' }, after_files: { 'main.tf': '# nothing' } };
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(empty))));
    const user = userEvent.setup();
    render(<AnalysisForm projectId="project" onSubmitted={vi.fn()} />);
    expect(screen.queryByRole('status')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Load an example' }));
    expect(await screen.findByRole('status')).toHaveTextContent('nothing to analyze');
    expect(screen.getByRole('button', { name: 'Analyze change' })).toBeEnabled();

    await user.type(screen.getByLabelText('Candidate HCL'), '{enter}module "net" {{}');
    expect(screen.queryByRole('status')).toBeNull();
  });
});
