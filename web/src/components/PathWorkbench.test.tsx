import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { reportSchema, type Report } from '../api';
import sshDemo from '../test/ssh-demo.json';
import { PathWorkbench } from './PathWorkbench';
import { changePairs, primaryPath } from './reportModel';

const risky = reportSchema.parse(sshDemo.risky);
const remediated = reportSchema.parse(sshDemo.remediated);
const path = () => screen.getByRole('group', { name: 'Attack path' });
const steps = () => [...path().querySelectorAll('.wb-step')].map(step => step.querySelector('.wb-name')?.textContent);
const links = () => [...path().querySelectorAll('.wb-link')].map(link => link.getAttribute('aria-label'));

describe('PathWorkbench', () => {
  it('shows the decision, score, changed values and every step of the blocking path', () => {
    render(<PathWorkbench report={risky} />);
    const answer = screen.getByLabelText('Analysis decision');
    expect(within(answer).getByText('BLOCK CHANGE')).toBeVisible();
    expect(within(answer).getByRole('group', { name: 'Score 100 to 20, change -80' })).toHaveTextContent('rough guide, not a guarantee');
    expect(within(answer).getByText(/Possible way in, found in your code/)).toBeVisible();
    expect(screen.getByLabelText('Responsible change')).toHaveTextContent(/10\.0\.0\.0\/24.*0\.0\.0\.0\/0/);
    expect(steps()).toEqual(['Internet', 'Web SG', 'Web Server', 'App Role', 'Customer Data', 'Sensitive tag']);
    expect(links()[0]).toBe('Internet to Web SG. New link. SSH · Port 22. CRITICAL');
    expect(links().filter(label => label?.includes('New link'))).toHaveLength(1);
    expect(screen.queryByText('Not reachable from the internet')).not.toBeInTheDocument();
  });

  it('draws the path from the report, not from a fixed sequence', () => {
    const full = risky.new_attack_paths[0]!;
    const short = { ...full, nodes: full.nodes.slice(0, 3), labels: full.labels.slice(0, 3), edges: full.edges.slice(0, 2), reaches_sensitive: false };
    render(<PathWorkbench report={{ ...risky, new_critical_paths: [], new_attack_paths: [short], after: { ...risky.after, attack_paths: [short] } }} />);
    expect(steps()).toEqual(['Internet', 'Web SG', 'Web Server']);
  });

  it('exposes the attack path as one tab stop with arrow-key movement inside', async () => {
    const user = userEvent.setup();
    render(<PathWorkbench report={risky} />);
    const buttons = [...path().querySelectorAll('button')];
    expect(buttons.filter(button => button.tabIndex === 0)).toHaveLength(1);
    expect(buttons[0]!.tabIndex).toBe(0);
    buttons[0]!.focus();
    await user.keyboard('{ArrowRight}');
    expect(buttons[1]).toHaveFocus();
    expect(buttons.filter(button => button.tabIndex === 0)).toEqual([buttons[1]]);
    await user.keyboard('{End}');
    expect(buttons.at(-1)).toHaveFocus();
    expect(buttons.at(-1)).toHaveTextContent(/Sensitive tag.*Marked sensitive/);
  });

  it('opens the evidence for a link, moves along the path and gives focus back', async () => {
    const user = userEvent.setup();
    render(<PathWorkbench report={risky} />);
    const link = screen.getByRole('button', { name: /^Internet to Web SG/ });
    await user.click(link);
    const details = screen.getByRole('dialog', { name: 'Internet → Web SG' });
    expect(link).toHaveAttribute('aria-expanded', 'true');
    expect(within(details).getByText(/main\.tf/)).toBeVisible();
    expect(within(details).getByText('cidr_blocks = ["10.0.0.0/24"]')).toBeVisible();
    expect(within(details).getByRole('button', { name: 'Close details' })).toHaveFocus();
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('dialog', { name: 'Web SG' })).toHaveTextContent('Step 2 of 6');
    await user.keyboard('{ArrowLeft}{ArrowLeft}');
    expect(screen.getByRole('dialog', { name: 'Internet' })).toBeVisible();
    expect(screen.getByRole('button', { name: 'Previous path item' })).toHaveAttribute('aria-disabled', 'true');
    await user.click(screen.getByRole('button', { name: 'Close details' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await waitFor(() => expect(link).toHaveFocus());
  });

  it('offers the fix only for the link this change opened', async () => {
    const user = userEvent.setup();
    render(<PathWorkbench report={risky} />);
    await user.click(screen.getByRole('button', { name: /^App Role to Customer Data/ }));
    expect(within(screen.getByRole('dialog')).queryByText('How to fix it')).not.toBeInTheDocument();
    expect(screen.getByRole('dialog')).toHaveTextContent('EXISTING');
  });

  it('opens the link behind the change from the changed code', async () => {
    render(<PathWorkbench report={risky} />);
    await userEvent.click(screen.getByRole('button', { name: /Inspect link/ }));
    expect(screen.getByRole('dialog', { name: 'Internet → Web SG' })).toBeVisible();
  });

  it('shows where the path broke after the fix without calling the rest safe', () => {
    render(<PathWorkbench report={remediated} />);
    expect(screen.getByText('SAFE TO MERGE')).toBeVisible();
    expect(screen.getByText('This does not prove the infrastructure is secure. Existing exposure and coverage gaps may remain.')).toBeVisible();
    expect(links()[0]).toBe('Internet to Web SG. Link removed');
    expect(links().filter(label => label?.includes('Link removed'))).toHaveLength(1);
    expect(screen.getAllByText('Not reachable from the internet')).toHaveLength(5);
  });

  it('keeps upstream steps reachable when a later link is the one that broke', () => {
    const removed = remediated.removed_edges[0]!;
    const edges = [removed, ...remediated.after.graph.edges];
    const lost = edges.find(edge => edge.relationship === 'CAN_ACCESS')!;
    const report: Report = { ...remediated, removed_edges: [lost], after: { ...remediated.after, graph: { ...remediated.after.graph, edges: edges.filter(edge => edge !== lost) } } };
    render(<PathWorkbench report={report} />);
    expect(links()[3]).toBe('App Role to Customer Data. Link removed');
    expect(screen.getAllByText('Not reachable from the internet')).toHaveLength(2);
  });

  it('shows the demo baseline as a baseline, with the link that is not there yet', () => {
    const baseline: Report = {
      ...risky, decision: 'SAFE TO MERGE', score: { before: 100, after: 100, delta: 0 }, after: risky.before, responsible_changes: [],
      new_attack_paths: [], new_critical_paths: [], new_edges: [], demo: { scenario_id: 'public_ssh', stage: 'safe', remediation_kind: 'supported_patch', note: '' },
    };
    render(<PathWorkbench report={baseline} reference={{ path: primaryPath(risky), pairs: changePairs(risky.responsible_changes) }} />);
    expect(screen.getByText('BASELINE')).toBeVisible();
    expect(screen.queryByText('SAFE TO MERGE')).not.toBeInTheDocument();
    expect(links()[0]).toBe('Internet to Web SG. No link');
    expect(screen.getByLabelText('Responsible change')).toHaveTextContent('10.0.0.0/24');
    expect(screen.getByLabelText('Responsible change')).not.toHaveTextContent('0.0.0.0/0');
  });

  it('says an incomplete review is a lower bound and lists only blocking gaps', () => {
    const report = reportSchema.parse({
      ...risky, decision: 'REVIEW REQUIRED', analysis_complete: false, new_critical_paths: [], new_attack_paths: [], new_edges: [],
      after: { ...risky.before }, diagnostics: [
        { code: 'UNEXPANDED_MODULE', severity: 'warning', message: 'One module', blocks_analysis: true },
        { code: 'UNEXPANDED_MODULE', severity: 'warning', message: 'Another module', blocks_analysis: true },
        { code: 'INVALID_POLICY', severity: 'warning', message: 'Policy document is templated', blocks_analysis: true },
        { code: 'UNSUPPORTED_RESOURCE', severity: 'warning', message: 'Outside modeled coverage (no reachability effect): aws_vpc', blocks_analysis: false },
      ],
    });
    render(<PathWorkbench report={report} />);
    expect(screen.getByRole('alert')).toHaveTextContent(/Analysis incomplete: there may be more paths/);
    expect(screen.getByText(/“No path found” does not mean safe here/)).toBeVisible();
    const coverage = screen.getByRole('list', { name: 'Analysis coverage' });
    expect(within(coverage).getByText('2× Modules not expanded')).toBeVisible();
    expect(within(coverage).getByText('1× IAM policy not evaluable')).toBeVisible();
    expect(coverage).not.toHaveTextContent('aws_vpc');
    expect(within(coverage).getByText('Human review required')).toBeVisible();
  });

  it('lets people choose between paths and labels one that already existed', async () => {
    const full = risky.new_attack_paths[0]!;
    const old = { ...full, nodes: full.nodes.slice(0, 3), labels: full.labels.slice(0, 3), edges: full.edges.slice(0, 2), reaches_sensitive: false };
    render(<PathWorkbench report={{ ...risky, after: { ...risky.after, attack_paths: [full, old] } }} />);
    const select = screen.getByRole('combobox', { name: 'Choose an attack path' });
    expect(within(select).getAllByRole('option')).toHaveLength(2);
    await userEvent.selectOptions(select, 'Path 2 of 2 · Existing · to Web Server');
    expect(steps()).toEqual(['Internet', 'Web SG', 'Web Server']);
    expect(screen.getByText('This path already existed. This change did not add it.')).toBeVisible();
  });

  it('falls back to the engine text when the edit is not a simple replacement', () => {
    render(<PathWorkbench report={{ ...risky, responsible_change: 'Review the responsible change directly.', responsible_changes: [{ file: 'main.tf', diff: '@@ -1 +1,2 @@\n+a\n+b' }] }} />);
    const change = screen.getByLabelText('Responsible change');
    expect(within(change).getByText('Review the responsible change directly.')).toBeVisible();
    expect(within(change).queryByRole('button')).not.toBeInTheDocument();
  });

  describe('settings that are dangerous without a path', () => {
    const label = 'Database aws_db_instance.main is open to the whole internet';
    const database = { label, delta: 1, severity: 'CRITICAL', detail: 'It has a public address and its security group allows 0.0.0.0/0 on port 5432. Fix: Set publicly_accessible = false and connect through a private network or VPN.' };
    const core = [
      { label: 'New critical attack paths', detail: 'No new internet-to-sensitive-data path', delta: 0, severity: 'NONE' },
      { label: 'Security score delta', detail: 'Score dropped by 40 points', delta: 40, severity: 'MEDIUM' },
    ];
    const exposed: Report = {
      ...risky, headline: `${label}. Opening a database to the internet is prohibited.`, findings: [...core, database],
      new_critical_paths: [], new_attack_paths: [], new_edges: [], after: risky.before,
    };

    it('shows the problem and its fix instead of an empty path area', () => {
      render(<PathWorkbench report={exposed} />);
      expect(screen.getByRole('heading', { name: 'Why this was flagged' })).toBeVisible();
      expect(screen.getByRole('heading', { name: label })).toBeVisible();
      expect(screen.getByText('It has a public address and its security group allows 0.0.0.0/0 on port 5432.')).toBeVisible();
      expect(screen.getByText('Set publicly_accessible = false and connect through a private network or VPN.')).toBeVisible();
      expect(screen.getByText(/risk on its own.*not proof of exploitability/)).toBeVisible();
      expect(screen.queryByText('No modeled attack path from the internet')).not.toBeInTheDocument();
      expect(screen.queryByText(/^Modeled attack path:/)).not.toBeInTheDocument();
    });
    it('still says when the analysis is incomplete', () => {
      render(<PathWorkbench report={{ ...exposed, analysis_complete: false }} />);
      expect(screen.getByRole('alert')).toHaveTextContent('Analysis incomplete');
      expect(screen.getByText(/paths may be missing/)).toBeVisible();
    });
    it('keeps the path map next to the problem when there is a path too', () => {
      render(<PathWorkbench report={{ ...risky, findings: [...core, database] }} />);
      expect(screen.getByRole('heading', { name: label })).toBeVisible();
      expect(steps()).toHaveLength(6);
    });
    it('lists three problems and counts the rest', () => {
      render(<PathWorkbench report={{ ...exposed, findings: [1, 2, 3, 4, 5].map(n => ({ ...database, label: `Problem ${n}` })) }} />);
      expect(screen.getAllByRole('heading', { name: /^Problem/ })).toHaveLength(3);
      expect(screen.getByText('+2 more under “What changed”')).toBeVisible();
    });
    it('does not present counts of zero as reasons for a review', () => {
      render(<PathWorkbench report={{ ...exposed, decision: 'REVIEW REQUIRED', findings: core }} />);
      expect(screen.getByText('Security score delta')).toBeVisible();
      expect(screen.queryByText('New critical attack paths')).not.toBeInTheDocument();
    });
  });
});

describe('how sure each link is', () => {
  it('draws only links read from the code as solid and says so in words', async () => {
    render(<PathWorkbench report={risky} />);
    expect([...path().querySelectorAll('.wb-link')].map(link => link.classList.contains('assumed'))).toEqual([false, false, true, true, false]);
    expect(links()[2]).toContain('Depends on a condition');
    expect(within(screen.getByRole('list', { name: 'What the lines mean' })).getAllByRole('listitem').map(item => item.textContent))
      .toEqual(['Read from the code', 'Possible, not fully checked', 'Added by this change']);
    await userEvent.click(screen.getByRole('button', { name: /^App Role to Customer Data/ }));
    expect(screen.getByRole('dialog')).toHaveTextContent('Other rules in the AWS account could still block it.');
  });

  it('never shows an unknown or missing level as certain', () => {
    const full = risky.new_attack_paths[0]!;
    const odd = { ...full, edges: full.edges.map((edge, index) => ({ ...edge, confidence: index ? undefined : 'constructor' })) };
    render(<PathWorkbench report={{ ...risky, new_critical_paths: [], new_attack_paths: [odd], after: { ...risky.after, attack_paths: [odd] } }} />);
    expect(path().querySelectorAll('.wb-link:not(.assumed)')).toHaveLength(0);
  });

  it('gives the whole path as text', async () => {
    render(<PathWorkbench report={risky} />);
    await userEvent.click(screen.getByText('Read this path as text'));
    const text = screen.getByText('Read this path as text').closest('details')!;
    expect(within(text).getAllByRole('listitem')).toHaveLength(5);
    expect(text).toHaveTextContent('Internet to Web SG: SSH · Port 22Added by this change. Read from the code. File: main.tf');
  });

  it('filters many paths by what the change did to them', async () => {
    const full = risky.new_attack_paths[0]!;
    const cut = (length: number) => ({ ...full, nodes: full.nodes.slice(0, length), labels: full.labels.slice(0, length), edges: full.edges.slice(0, length - 1), reaches_sensitive: false });
    render(<PathWorkbench report={{ ...risky, after: { ...risky.after, attack_paths: [full, cut(3), cut(4)] } }} />);
    const filter = screen.getByRole('group', { name: 'Show paths' });
    await userEvent.click(within(filter).getByRole('button', { name: 'Existing 2' }));
    expect(screen.getAllByRole('option').map(option => option.textContent)).toEqual([expect.stringContaining('Path 1 of 2 · Existing'), expect.stringContaining('Path 2 of 2 · Existing')]);
    expect(steps()).toHaveLength(3);
    await userEvent.click(within(filter).getByRole('button', { name: 'New 1' }));
    expect(steps()).toHaveLength(6);
  });
});
