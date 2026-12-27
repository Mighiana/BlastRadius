import { Link } from 'react-router-dom';
import { brand } from '../brand';
import { Check } from 'lucide-react';
import { planHistorySchema, plansSchema, usageHistorySchema, usageSchema } from '../api';
import { useResource } from '../hooks';
import { planName } from '../plans';
import { useOrganization, useSession } from '../session';
import { AuthGate } from '../components/AuthGate';
import { WorkspaceNav } from '../components/WorkspaceNav';
import { Empty, ErrorNotice, Loading, PageHeading } from '../components/UI';
import { UsageSummary } from './Workspace';
import '../usage.css';

const day = (seconds: number) => new Date(seconds * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

const audience: Record<string, string> = {
  free: 'For trying it on one Terraform project.',
  pro: 'For a small team with a few projects.',
  team: 'For a larger team with shared rules.',
  enterprise: 'For more than 25 people or projects.',
};

export function PlanCards({ currentPlan }: { currentPlan?: string }) {
  const catalog = useResource('/api/plans', plansSchema);
  const { session, originMismatch } = useSession();
  const limit = (value: number, agreed: boolean) => agreed ? 'By agreement' : value.toLocaleString('en-US');
  return <>
    <ErrorNotice error={catalog.error} retry={catalog.reload} />
    {catalog.loading && <Loading>Loading plans…</Loading>}
    {catalog.data && <div className="plan-sheet">{catalog.data.plans.map(plan => {
      const id = `plan-${plan.code}`;
      const extras = [
        plan.code === 'free' && 'The same analysis as every other plan',
        plan.features.sarif && 'SARIF reports for code scanning',
        plan.features.advanced_policy && 'Your own rules for each project',
        plan.features.organization_policy && 'Shared rules for the whole workspace',
        plan.features.team && 'Invitations and roles',
        plan.features.audit && 'A log of who changed what',
      ].filter((text): text is string => Boolean(text));
      return <article key={plan.code} aria-labelledby={id}>
        <h2 id={id}>{plan.name}</h2>
        <p className="plan-price"><strong>{plan.monthly_price_usd === null ? 'By agreement' : `$${plan.monthly_price_usd}`}</strong>
          <span>{plan.assignment === 'signup' ? 'Available now' : plan.monthly_price_usd === null ? 'Not on sale yet' : 'a month, proposed price'}</span>
          {plan.yearly_price_usd !== null && <span>or ${plan.yearly_price_usd} a year</span>}</p>
        <p className="plan-for">{audience[plan.code]}</p>
        <dl>
          <div><dt>Changes a month</dt><dd>{limit(plan.limits.analyses_per_month, plan.configurable)}</dd></div>
          <div><dt>Projects</dt><dd>{limit(plan.limits.projects, plan.configurable)}</dd></div>
          <div><dt>People</dt><dd>{limit(plan.limits.members, plan.configurable)}</dd></div>
          <div><dt>Results kept</dt><dd>{plan.configurable ? 'By agreement' : `${plan.limits.retention_days} days`}</dd></div>
        </dl>
        <ul>{extras.map(text => <li key={text}><Check size={17} aria-hidden="true" />{text}</li>)}</ul>
        {currentPlan === plan.code
          ? <button type="button" className="button secondary" disabled>Current plan</button>
          : plan.assignment === 'signup'
            ? (currentPlan ? null : originMismatch && session ? <a className="button primary" href={`${new URL(session.auth.public_url).origin}/dashboard`}>Get started at configured origin</a> : <Link className="button primary" to="/dashboard">Get started</Link>)
            : <Link className="button secondary" aria-describedby={id} to="/beta">Request early access</Link>}
      </article>;
    })}</div>}
    {catalog.data && <p className="plan-foot">One pull request counts once a month for up to 20 checks, so an update costs nothing. Every plan includes the full analysis with JSON and Markdown reports. Starter, Team and Enterprise cannot be bought yet: we give access by hand during the beta, and a request does not guarantee it.</p>}
  </>;
}
function History({ orgId, manager }: { orgId: string; manager: boolean }) {
  const base = `/api/organizations/${encodeURIComponent(orgId)}`;
  const months = useResource(`${base}/usage/history`, usageHistorySchema);
  const plans = useResource(manager ? `${base}/plan-history` : null, planHistorySchema);
  return <>
    <ErrorNotice error={months.error} retry={months.reload} />
    {months.data && months.data.months.length > 0 && <div className="table-scroll"><table><caption>Usage by month (UTC)</caption>
      <thead><tr><th scope="col">Month</th><th scope="col">Changes counted</th><th scope="col">Report exports</th></tr></thead>
      <tbody>{months.data.months.map(month => <tr key={month.period}><th scope="row">{month.period}</th><td>{month.analyses.toLocaleString()}</td><td>{month.exports.toLocaleString()}</td></tr>)}</tbody>
    </table></div>}
    <ErrorNotice error={plans.error} retry={plans.reload} />
    {plans.data && plans.data.changes.length > 0 && <div className="table-scroll"><table><caption>Plan changes</caption>
      <thead><tr><th scope="col">Date (UTC)</th><th scope="col">From</th><th scope="col">To</th></tr></thead>
      <tbody>{plans.data.changes.map((change, index) => <tr key={`${change.changed_at}-${index}`}><th scope="row">{day(change.changed_at)}</th><td>{planName(change.before ?? 'unknown')}</td><td>{planName(change.after ?? 'unknown')}</td></tr>)}</tbody>
    </table></div>}
  </>;
}
const amount = (count: number, word: string) => `${count.toLocaleString()} ${count === 1 ? word : `${word}s`}`;
function Usage() {
  const { organization: org } = useOrganization();
  const usage = useResource(org ? `/api/organizations/${encodeURIComponent(org.id)}/usage` : null, usageSchema);
  return <><WorkspaceNav />
    {!org ? <Empty title="No workspace yet"><Link to="/dashboard">Create a workspace</Link></Empty> : <section className="panel billing-summary">
      <div className="panel-heading"><h2>{org.name} · {planName(usage.data?.plan ?? org.plan)}</h2><button className="button secondary" onClick={usage.reload}>Refresh usage</button></div>
      <ErrorNotice error={usage.error} retry={usage.reload} />
      {usage.loading && <Loading>Loading usage…</Loading>}
      {usage.data && <><UsageSummary organization={{ ...org, usage: usage.data }} />
        {usage.data.remaining && usage.data.resets_at && <p className="usage-left">{amount(usage.data.remaining.analyses_per_month, 'change')} left this month. Resets {day(usage.data.resets_at)} (UTC). {usage.data.remaining.projects === 0 && usage.data.remaining.members === 0
          ? `You have reached your ${planName(usage.data.plan)} plan limits (${amount(usage.data.limits.projects, 'project')}, ${amount(usage.data.limits.members, 'member')}).`
          : `You can still add ${amount(usage.data.remaining.projects, 'project')} and ${amount(usage.data.remaining.members, 'member')}.`}</p>}
        <dl className="facts"><div><dt>Projects</dt><dd>{usage.data.projects} / {usage.data.limits.projects}</dd></div><div><dt>Members</dt><dd>{usage.data.members} / {usage.data.limits.members}</dd></div><div><dt>Pending invitations</dt><dd>{usage.data.pending_invitations}</dd></div><div><dt>Report exports this month</dt><dd>{usage.data.exports}</dd></div><div><dt>Results are kept for</dt><dd>{usage.data.limits.retention_days} days</dd></div><div><dt>SARIF</dt><dd>{usage.data.features.sarif ? 'Available' : 'From the Starter plan'}</dd></div></dl>
        <p>After that time you can no longer open a result. Deleting a result does not give the change back.</p>
      </>}
      <History orgId={org.id} manager={org.role === 'owner' || org.role === 'admin'} />
      <p className="notice">Payments are switched off, so nothing can be charged. During the beta, the operator can give a workspace a paid plan.</p>
    </section>}</>;
}
export function Pricing() {
  return <div className="container page"><PageHeading title="Start free. Grow when you need to.">Only the Free plan is open today. The other prices are proposals, and nobody can be charged yet.</PageHeading><PlanCards />
    <section className="plan-local"><h2>The first 10 teams pay $49</h2><p>When sales start, the first 10 teams get Team for $49 instead of $99 a month in their first year. In return we ask for honest feedback about what helped and what did not.</p><Link className="button secondary" to="/beta">Ask to be one of them</Link></section>
    <section className="plan-local"><h2>Prefer to run it yourself?</h2><p>The command line tool and the GitHub Actions workflow run in your own environment. They need no account and have no monthly limit. Their results stay there and do not appear in your workspace here.</p><Link className="button secondary" to="/guide">Read the setup guide</Link></section>
    <section className="plan-questions"><h2>Questions about plans</h2><div className="faq">{[
      ['What counts as a change?', 'A pull request counts once a month, however often you update it. Only a very long one, with more than 20 checks in a month, counts once more for each further 20. An upload on this site counts each time. A change also counts if its check fails because of its files. A rejected upload or a public demo does not count. When our own service interrupts a check, an upload is given back, and a pull request is checked again without a second count in the same month.'],
      ['What happens when I reach the limit?', 'New changes are refused until the count starts again on the first day of the next month (UTC). Pull requests that already counted this month are still checked until they would count once more. Nothing is charged, and your existing results stay available for as long as your plan keeps them.'],
      ['Do I need to share AWS credentials?', `No. You upload Terraform files, or a plan in JSON format that you made yourself. ${brand.name} never connects to your AWS account.`],
      [`Does ${brand.name} change my infrastructure?`, 'No. It reads your files. It does not run Terraform, and it does not deploy anything. A suggested fix is only a suggestion until you apply it.'],
      ['What does SAFE TO MERGE mean?', 'No new blocking problem was found in the parts that were checked. It does not prove that your infrastructure is secure: older problems, or services that are not covered, can remain.'],
      ['How long are results kept?', 'For the number of days shown in your plan. After that you can no longer open them. Reports that you downloaded stay with you.'],
      ['When can I buy a paid plan?', 'There is no date yet. The prices can still change, and payments are switched off. A request for early access does not create an account and does not send an email.'],
    ].map(([question, answer]) => <details key={question}><summary>{question}</summary><p>{answer}</p></details>)}</div></section>
  </div>;
}
function BillingContent() {
  const { organization } = useOrganization();
  return <><Usage /><PlanCards currentPlan={organization?.plan} /></>;
}
export default function Billing() {
  const { session, loading } = useSession();
  const signedIn = session?.authenticated === true;
  const showPlansFirst = !signedIn && (!loading || session !== null);
  return <div className="container page">
    <PageHeading title={showPlansFirst ? 'Plans and pricing' : 'Usage and plans'}>
      {showPlansFirst ? 'Free during the beta. Paid plans are proposed prices and cannot be bought yet.' : 'What this workspace has used and what it includes.'}
    </PageHeading>
    {showPlansFirst ? <><PlanCards /><AuthGate>{null}</AuthGate></> : <AuthGate><BillingContent /></AuthGate>}
  </div>;
}
