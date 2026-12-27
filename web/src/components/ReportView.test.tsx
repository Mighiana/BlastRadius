import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ReportView } from './ReportView';
import { risky, safe } from '../test/fixtures';
import { validateFiles, validatePlan } from './AnalysisForm';

describe('fix check', () => {
  const check = { status: 'verified' as const, decision: 'SAFE TO MERGE', analysis_complete: true, critical_paths_before: 1, critical_paths_after: 0, summary: 'Checked again: SAFE TO MERGE.' };
  const show = async (verification: NonNullable<typeof risky.remediation.verification> | null | undefined) => {
    render(<ReportView report={{ ...risky, remediation: { ...risky.remediation, verification } }} />);
    await userEvent.click(screen.getByRole('button', { name: 'How to fix it' }));
  };
  it('says a patch is safe only when it was verified', async () => {
    await show(check);
    expect(screen.getByText('Fix checked: safe to merge')).toBeVisible();
    expect(screen.getByText('Critical paths: 1 before the patch, 0 after it.')).toBeVisible();
  });
  it.each([['partial', /does not solve everything/], ['unresolved', /does not solve the problem/]] as const)('warns when the patch is %s', async (status, text) => {
    await show({ ...check, status, decision: 'REVIEW REQUIRED' });
    expect(screen.getByText(text)).toBeVisible();
    expect(screen.queryByText('Fix checked: safe to merge')).not.toBeInTheDocument();
  });
  it('asks for another analysis when an older report has no check', async () => {
    await show(undefined);
    expect(screen.queryByText('Fix checked: safe to merge')).not.toBeInTheDocument();
    expect(screen.getByText(/submit another analysis to verify/)).toBeInTheDocument();
  });
});

describe('report evidence and graph', () => {
  it('summarizes blocking coverage diagnostics for incomplete reports', () => {
    const report = {
      ...risky,
      decision: 'REVIEW REQUIRED' as const,
      analysis_complete: false,
      diagnostics: [
        { code: 'UNSUPPORTED_RESOURCE', severity: 'warning', message: 'Outside modeled coverage: aws_lambda_function', blocks_analysis: true },
        { code: 'UNSUPPORTED_RESOURCE', severity: 'warning', message: 'Outside modeled coverage: aws_db_instance', blocks_analysis: true },
        { code: 'UNSUPPORTED_RESOURCE', severity: 'warning', message: 'Outside modeled coverage (no reachability effect): aws_vpc', blocks_analysis: false },
        { code: 'model_limitations', severity: 'info', message: 'Synthetic notice without a blocking flag' },
        { code: 'UNEXPANDED_MODULE', severity: 'warning', message: 'Module cannot be expanded', blocks_analysis: true },
        { code: 'UNEXPANDED_MODULE', severity: 'warning', message: 'Module cannot be expanded', blocks_analysis: true },
      ],
    };
    render(<ReportView report={report} />);
    expect(screen.getByText(/2 resource types outside coverage/)).toBeVisible();
    const coverage = screen.getByRole('list', { name: 'Analysis coverage' });
    expect(within(coverage).getByText('2× Modules not expanded')).toBeVisible();
    const summary = screen.getByText('Why this needs review').parentElement!;
    expect(within(summary).getByText('2× Modules not expanded')).toBeVisible();
    expect(within(summary).queryByText(/aws_vpc|Synthetic notice/)).not.toBeInTheDocument();
  });
  it('uses blocked wording and splits module-address coverage gaps', () => {
    const report = {
      ...risky,
      analysis_complete: false,
      diagnostics: [
        { code: 'UNSUPPORTED_RESOURCE', severity: 'warning', message: 'Outside modeled coverage: module.web.aws_instance.server (module/indexed address not modeled)', blocks_analysis: true },
        { code: 'UNSUPPORTED_RESOURCE', severity: 'warning', message: 'Outside modeled coverage: aws_db_instance', blocks_analysis: true },
      ],
    };
    render(<ReportView report={report} />);
    expect(screen.getByText('The change is blocked, and the model also could not fully evaluate it — more paths may exist. Counts are lower bounds.')).toBeVisible();
    const summary = screen.getByText('Coverage gaps in this analysis').parentElement!;
    expect(within(summary).getByText('1 resources at module or indexed addresses not modeled: module.web.aws_instance.server')).toBeVisible();
    expect(within(summary).getByText('1 resource types outside coverage: aws_db_instance')).toBeVisible();
    expect(within(summary).getByText('Resources inside modules or created with count/for_each are not expanded, even when the type is supported.')).toBeVisible();
  });
  it('does not render review reasons for complete reports', () => {
    render(<ReportView report={safe} />);
    expect(screen.queryByText('Why this needs review')).not.toBeInTheDocument();
  });
  it('says next to SAFE what the answer does not cover, and only there', () => {
    const link = () => screen.queryByRole('link', { name: 'What is checked, and what is not' });
    const stage = (name: 'safe' | 'remediated') => ({ ...safe, demo: { scenario_id: 'public_ssh', stage: name, remediation_kind: 'supported_patch' as const, note: '' } });
    const { rerender } = render(<ReportView report={safe} />);
    expect(link()).toHaveAttribute('href', '/guide#model');
    rerender(<ReportView report={stage('remediated')} />);
    expect(link()).toBeInTheDocument();
    for (const report of [risky, stage('safe'), { ...safe, nothing_to_analyze: true }, { ...safe, decision: 'REVIEW REQUIRED' as const, analysis_complete: false }]) {
      rerender(<ReportView report={report} />);
      expect(link()).not.toBeInTheDocument();
    }
  });
  it('opens one section at a time below the workbench', async () => {
    const user = userEvent.setup();
    render(<ReportView report={risky} />);
    const fix = screen.getByRole('button', { name: 'How to fix it' });
    expect(fix).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('region', { name: 'How to fix it' })).not.toBeInTheDocument();
    await user.click(fix);
    expect(screen.getByRole('region', { name: 'How to fix it' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Coverage' }));
    expect(fix).toHaveAttribute('aria-expanded', 'false');
    expect(screen.getByRole('region', { name: 'Coverage' })).toBeVisible();
  });
  it('leads from a saved blocked analysis to the fix, but not from the public demo', async () => {
    const { unmount } = render(<ReportView report={risky} />);
    expect(screen.queryByRole('button', { name: 'See the fix' })).not.toBeInTheDocument();
    unmount();
    render(<ReportView report={risky} jobId="saved" />);
    await userEvent.click(screen.getByRole('button', { name: /^Internet to Customer Data/ }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'See the fix' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'How to fix it' })).toBeVisible();
  });
  it('never renders or exports an incomplete result claiming SAFE', () => {
    render(<ReportView report={{ ...safe, analysis_complete: false }} />);
    expect(screen.getByRole('alert')).toHaveTextContent('The analysis result is inconsistent');
    expect(screen.queryByText('SAFE TO MERGE')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'JSON' })).not.toBeInTheDocument();
  });
  it('shows SAFE for services that the policy sends elsewhere, and only with that reason', () => {
    const place = { address: 'fastly_service_vcl.cdn', text: 'name changed', provider: 'fastly', topic: 'not AWS' };
    const sent = { ...safe, analysis_complete: false, change_analysis_complete: false, reviewed_elsewhere: ['fastly'], places_to_look: [place] };
    const { unmount } = render(<ReportView report={sent} />);
    expect(screen.queryByText(/The analysis result is inconsistent/)).not.toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Reviewed elsewhere' })).toHaveTextContent('fastly_service_vcl.cdn');
    unmount();
    for (const wrong of [{ reviewed_elsewhere: [] }, { reviewed_elsewhere: ['datadog'] }, { places_to_look: [] }, { places_to_look: [place, { ...place, provider: '' }] },
      { newly_exposed: ['aws_lb.web'] }, { new_critical_paths: risky.new_critical_paths }, { nothing_to_analyze: true }, { change_analysis_complete: true }, { analysis_complete: true }, { decision: 'REVIEW REQUIRED' }, { score: { ...safe.score, delta: -1 } },
      { after: { ...safe.after, paths_truncated: true } }, { new_public_ingress: [{ group: 'g', outcome: 'review', summary: 's' }] }]) {
      const view = render(<ReportView report={{ ...sent, ...wrong }} />);
      expect(screen.getByRole('alert')).toHaveTextContent('The analysis result is inconsistent');
      view.unmount();
    }
  });
  it('shows a result that is complete for the change only as SAFE with a visible caveat', () => {
    render(<ReportView report={{ ...safe, analysis_complete: false, change_analysis_complete: true }} />);
    expect(screen.queryByText('The analysis result is inconsistent')).not.toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Nothing in your change needs a review. Parts that were already there were not checked.');
    expect(screen.queryByText(/The decision is REVIEW REQUIRED/)).not.toBeInTheDocument();
    expect(screen.queryByText('Why this needs review')).not.toBeInTheDocument();
  });
  it('explains a demo baseline without implying that a candidate change exists', async () => {
    render(<ReportView report={{ ...safe, responsible_changes: [], demo: {
      scenario_id: 'public_ssh', stage: 'safe', remediation_kind: 'supported_patch', note: '',
    } }} />);
    expect(screen.getByLabelText('Responsible change')).toHaveTextContent('Before configuration — no After change yet.');
    await userEvent.click(screen.getByRole('button', { name: 'What changed' }));
    expect(screen.getByText(/No HCL source changes to display/)).toBeVisible();
  });
  it('shows the backend decision, all modeled resources and disclosed evidence', async () => {
    const user = userEvent.setup();
    render(<ReportView report={risky} />);
    expect(screen.getByLabelText('Analysis decision')).toHaveTextContent('BLOCK CHANGE');
    expect(screen.getByRole('group', { name: 'Score 100 to 35, change -65' })).toHaveTextContent('rough guide, not a guarantee');
    await user.click(screen.getByRole('button', { name: 'All resources' }));
    const resources = within(screen.getByRole('region', { name: 'All resources' }));
    const summary = resources.getByText('public access', { exact: true }).closest('summary');
    await user.click(summary!);
    expect(summary?.parentElement).toHaveAttribute('open');
    expect(resources.getByText('acl = "public-read"')).toBeVisible();
    await user.selectOptions(resources.getByRole('combobox', { name: 'Resource' }), 'Customer Data · S3 bucket');
    expect(resources.getByText(/marked sensitive/)).toBeVisible();
    await user.click(resources.getByRole('button', { name: 'Before' }));
    expect(resources.getByText(/No modeled relationships/)).toBeVisible();
  });
  it('escapes malicious resource names and never interprets report HTML', () => {
    const value = '<img src=x onerror=alert(1)>';
    const report = { ...risky, headline: value, responsible_change: '<script>alert(1)</script>' };
    const { container } = render(<ReportView report={report} />);
    expect(screen.getByRole('heading', { name: value })).toBeVisible();
    expect(container.querySelector('img,script')).toBeNull();
  });
  it('does not infer score 100 from SAFE or claim no existing exposure', () => {
    render(<ReportView report={{ ...safe, score: { before: 85, after: 85, delta: 0 } }} />);
    const answer = screen.getByLabelText('Analysis decision');
    expect(within(answer).getByText('SAFE TO MERGE')).toBeVisible();
    const score = within(answer).getByRole('group', { name: 'Score 85 to 85, change 0' });
    expect(score).toHaveClass('neutral');
    expect(screen.queryByText('100', { exact: true })).not.toBeInTheDocument();
    expect(within(answer).getByText('This does not prove the infrastructure is secure. Existing exposure and coverage gaps may remain.')).toBeVisible();
  });
  it('disables persisted SARIF when stripped by the server entitlement gate', async () => {
    render(<ReportView jobId="saved" report={{ ...risky, reports: { markdown: risky.reports.markdown } }} />);
    await userEvent.click(screen.getByRole('button', { name: 'Export' }));
    expect(screen.getByRole('button', { name: 'SARIF' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'JSON' })).toBeEnabled();
    expect(screen.getByText(/SARIF export of a saved report needs/)).toBeInTheDocument();
  });
  it('enables real SARIF for an entitled persisted report and public demo', async () => {
    const { rerender } = render(<ReportView report={risky} />);
    await userEvent.click(screen.getByRole('button', { name: 'Export' }));
    expect(screen.getByRole('button', { name: 'SARIF' })).toBeEnabled();
    rerender(<ReportView report={risky} jobId="saved" />);
    expect(screen.getByRole('button', { name: 'SARIF' })).toBeEnabled();
  });
});
describe('upload guardrails', () => {
  it.each(['../main.tf', 'folder/main.tf', '.hidden.tf', 'evil..tf', 'plan.json'])('rejects path or unsupported filename %s', name => {
    expect(() => validateFiles({ [name]: 'content' })).toThrow('plain .tf files');
  });
  it('explains specific wrong file types without echoing file content', () => {
    expect(() => validateFiles({ 'infra.zip': 'SECRET_TOKEN' })).toThrow(/ZIP files are not supported/);
    expect(() => validateFiles({ 'prod.tfvars': 'db_pass = "SECRET_TOKEN"' })).toThrow(/Do not upload \.tfvars files/);
    expect(() => validateFiles({ 'terraform.tfstate': '{}' })).toThrow(/State files \(\.tfstate\) are not supported/);
    expect(() => validateFiles({ 'plan.tfplan': 'binary' })).toThrow(/Binary plan files are not supported/);
    expect(() => validateFiles({ [`${'a'.repeat(101)}.tf`]: '' })).toThrow(/Filename is too long/);
    try { validateFiles({ 'prod.tfvars': 'SECRET_TOKEN_NEVER_ECHO' }); } catch (err) {
      expect((err as Error).message).not.toContain('SECRET_TOKEN_NEVER_ECHO');
    }
  });
  it('rejects empty maps, oversized file counts and binary contents', () => {
    expect(() => validateFiles({})).toThrow('at least one');
    expect(() => validateFiles(Object.fromEntries(Array.from({ length: 61 }, (_, i) => [`file${i}.tf`, ''])))).toThrow('60');
    expect(() => validateFiles({ 'main.tf': '\0' })).toThrow('plain text');
  });
  it('hides numeric score 100 when nothing was analyzed', () => {
    render(<ReportView report={{ ...safe, decision: 'REVIEW REQUIRED', nothing_to_analyze: true, score: { before: 100, after: 100, delta: 0 } }} />);
    expect(screen.getByRole('group', { name: /Score unavailable/ })).toHaveTextContent('—');
    expect(screen.queryByText('100', { exact: true })).not.toBeInTheDocument();
    expect(() => validatePlan('{"terraform_version":"1.9.0","resources":[]}')).toThrow(/Terraform state file, not a plan/);
  });
  it('accepts flat Terraform text as data', () => {
    expect(() => validateFiles({ 'main.tf': 'resource "aws_s3_bucket" "data" {}' })).not.toThrow();
  });
  it.each(['not-json', 'null', '[]', '{"wrong":true}', '{"planned_values":null}', '{"resource_changes":[{"invalid":"shape"}]}'])('rejects invalid plan %s', value => {
    expect(() => validatePlan(value)).toThrow();
  });
  it('accepts Terraform plan JSON without running it', () => {
    expect(validatePlan('{"resource_changes":[]}')).toEqual({ resource_changes: [] });
  });
});
