import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { reportSchema, type Report } from '../api';
import sshDemo from '../test/ssh-demo.json';
import { PathWorkbench, shortHeadline } from './PathWorkbench';

const safe = reportSchema.parse(sshDemo.remediated);
const place = (n: number) => ({ address: `aws_lb.n${n}`, text: 'is new', topic: 'network' });
const review = (count: number, headline: string): Report => ({
  ...safe, decision: 'REVIEW REQUIRED', analysis_complete: false, change_analysis_complete: false, headline,
  places_to_look: Array.from({ length: count }, (_, n) => place(n)),
});

describe('places to look at', () => {
  it('lists the places instead of a long sentence', () => {
    render(<PathWorkbench report={review(2, 'Look at 2 places before merging (network): aws_lb.n0: is new; aws_lb.n1: is new. The other edits in this change need no review.')} />);
    expect(screen.getByRole('heading', { name: 'Look at 2 places before merging (network).' })).toBeVisible();
    expect(screen.getAllByText('network', { selector: 'small' })).toHaveLength(2);
    const list = screen.getByRole('group', { name: 'Places to look at' });
    expect(within(list).getAllByRole('listitem').map(item => item.textContent)).toEqual(['aws_lb.n0is newnetwork', 'aws_lb.n1is newnetwork']);
    expect(list).toHaveTextContent('The other edits in this change need no review.');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('keeps a long list short until it is opened, and promises nothing about the rest', async () => {
    render(<PathWorkbench report={review(9, 'Look at 9 places before merging: aws_lb.n0: is new; and 8 more. More is listed below.')} />);
    const list = screen.getByRole('group', { name: 'Places to look at' });
    expect(within(list).getByText('aws_lb.n8')).not.toBeVisible();
    await userEvent.setup().click(within(list).getByText('3 more'));
    expect(within(list).getByText('aws_lb.n8')).toBeVisible();
    expect(list).not.toHaveTextContent('need no review');
  });

  it('keeps a danger in the headline, and an older result as it was', () => {
    expect(shortHeadline('aws_lb.n0 can now be reached from the internet. Look at one place before merging: aws_lb.n0: is new. More is listed below.', [place(0)]))
      .toBe('aws_lb.n0 can now be reached from the internet. Look at one place before merging.');
    expect(shortHeadline('Something else.', [place(0)])).toBe('Something else.');
    const old = { ...review(0, 'Parts of this change could not be checked automatically. Review the items below.'), places_to_look: undefined };
    render(<PathWorkbench report={old} />);
    expect(screen.getByRole('alert')).toHaveTextContent('Analysis incomplete');
    expect(screen.queryByRole('group', { name: 'Places to look at' })).not.toBeInTheDocument();
  });

  it('says that a team reviews these parts elsewhere', () => {
    render(<PathWorkbench report={{ ...review(1, 'BlastRadius found no AWS change requiring review within its coverage. The policy says fastly changes are reviewed elsewhere (fastly_service_vcl.cdn).'), decision: 'SAFE TO MERGE' }} />);
    expect(screen.getByRole('group', { name: 'Reviewed elsewhere' })).toHaveTextContent('Not checked here. Your policy says that these parts are reviewed elsewhere:');
    expect(screen.queryByRole('group', { name: 'Places to look at' })).not.toBeInTheDocument();
  });
});
