import { ArrowRight, Ban, Check, CircleAlert, CircleCheck, FileCode2, GitPullRequest, Minus } from 'lucide-react';
import { Link } from 'react-router-dom';
import { plansSchema, type Report } from '../api';
import { brand } from '../brand';
import { CodeBlock } from '../components/CodeBlock';
import { SimulationNote, StageAction, StageStatus, StageSwitch, useDemo } from '../components/DemoWorkbench';
import { PathWorkbench } from '../components/PathWorkbench';
import { Decision, ErrorNotice, Loading } from '../components/UI';
import { useResource } from '../hooks';
import { demoLink, shownChange, useScenarios } from '../scenarios';

type Demo = ReturnType<typeof useDemo>;

function LandingDemo({ demo }: { demo: Demo }) {
  const toolbar = <><p className="wb-title"><FileCode2 size={22} aria-hidden="true" /><span>Public SSH exposure</span><small>Interactive demo</small></p><StageSwitch stage={demo.stage} onChange={demo.setStage} /></>;
  const footer = <><SimulationNote /><Link className="text-link" to="/demo">Open the full demo</Link></>;
  return <div className="product-preview">
    <StageStatus stage={demo.stage} report={demo.report} loading={demo.loading} />
    {demo.report ? <div aria-busy={demo.loading} className={demo.loading ? 'wb-pending' : undefined}><PathWorkbench report={demo.report} toolbar={toolbar} footer={footer} reference={demo.reference}
      action={<StageAction stage={demo.stage} loading={demo.loading} onChange={demo.setStage} />} /></div>
      : <section className="wb" aria-label="Interactive demo"><div className="wb-toolbar">{toolbar}</div><div className="wb-blank">
        {demo.error ? <ErrorNotice error={demo.error} retry={demo.reload} /> : <Loading>Tracing the path in this example…</Loading>}</div><div className="wb-footer">{footer}</div></section>}
  </div>;
}

function Answers() {
  const { scenarios, error, loading, reload } = useScenarios();
  return <section className="container landing-section" id="examples">
    <div className="section-intro"><h2>A diff shows the line. It does not show what the line opens.</h2>
      <p>These are small changes that look alike in a review. The answers come from the engine, not from us: some are blocked, some need a person, and some are fine.</p></div>
    <ErrorNotice error={error} retry={reload} />{loading && <Loading>Loading examples…</Loading>}
    {!!scenarios.length && <ul className="answers">{scenarios.map(item => <li key={item.id}><Link to={demoLink(item.id)}>
      <span className="answers-change"><strong>{item.title}</strong><code>{shownChange(item.change)}</code></span>
      <span className="answers-result">{item.decision ? <Decision decision={item.decision} /> : null}<span>{item.headline ?? 'Open the example to see the answer.'}</span></span>
    </Link></li>)}</ul>}
  </section>;
}

function VerifiedFix({ report }: { report: Report | undefined }) {
  const check = report?.remediation.verification;
  const lines = report?.remediation.diff.split('\n').filter(line => /^[+-][^+-]/.test(line)) ?? [];
  return <section className="landing-band"><div className="container landing-split">
    <div className="section-intro"><h2>A fix counts only after a second analysis.</h2>
      <p>For changes with a clear correction, {brand.name} proposes a patch, applies it to a temporary copy and analyses that copy again. Your files are never edited, and the original decision stays.</p>
      <p>Permissions and access policies get written advice instead, because only you know who should have access.</p></div>
    {report && check && !!lines.length ? <ol className="proof" aria-label="How this example fix was checked">
      <li><h3>Patch proposed</h3><pre className="proof-diff"><code>{lines.map((line, index) => <span key={index} className={line[0] === '+' ? 'now' : 'old'}>{line}{'\n'}</span>)}</code></pre></li>
      <li><h3>Copy analysed again</h3><p>Critical paths: {check.critical_paths_before} before the patch, {check.critical_paths_after} after it.</p></li>
      <li><h3>Result</h3><p>{check.decision && <Decision decision={check.decision} />}</p></li>
    </ol> : <p className="muted">The checked fix appears here when the example above has loaded.</p>}
  </div></section>;
}

const VERDICTS = [
  { kind: 'block', icon: Ban, name: 'BLOCK CHANGE', text: 'A new path to sensitive data, or something your policy forbids.' },
  { kind: 'review', icon: CircleAlert, name: 'REVIEW REQUIRED', text: 'New exposure, or something that could not be checked. A person decides.' },
  { kind: 'safe', icon: CircleCheck, name: 'SAFE TO MERGE', text: 'Nothing new found in the parts that are covered.' },
];
const ASSISTANT = 'claude mcp add --transport stdio blastradius -- \\\n  /opt/venv/bin/blastradius-mcp --root /work/project';
const COMPARE = 'python -m blastradius.cli \\\n  --before main-copy/ \\\n  --after my-change/ \\\n  --format pr';
const COVERED = ['Security groups, also as separate rules', 'EC2 instances and their roles', 'IAM permissions and who can assume a role', 'S3 access lists, policies and public access blocks', 'KMS keys and SNS topics', 'Public databases and Lambda URLs'];
const NOT_COVERED = ['Modules, count and for_each', 'Values set outside the files', 'Routing, network ACLs and account-wide rules', 'What is running in your account now', 'Azure and Google Cloud'];
const FAQ = [
  ['Does SAFE TO MERGE mean my infrastructure is secure?', 'No. It means this change adds no new finding in the parts that are covered. Older exposure may remain, and every report lists what could not be checked.'],
  ['Does an AI make the decision?', 'No. The decision comes from fixed rules, so the same input gives the same answer. An AI assistant can ask for a check, but it cannot change the result.'],
  ['Do you need access to my AWS account?', 'No. The check reads Terraform files or a saved plan. It never runs Terraform and never asks for AWS keys.'],
  ['What happens to uploaded files?', 'The demo uses fixed examples and stores nothing. Workspace reports are stored and can include parts of your Terraform, so never upload secrets. To keep everything on your machine, use the command line or the assistant connection.'],
  ['Is a path proof of an attack?', 'No. A path is evidence to review: it shows how your configuration connects, not that someone has used it.'],
  ['Is it ready for production use?', 'It is a beta. Use it next to your normal review, not instead of it.'],
];

function PricePreview() {
  const catalog = useResource('/api/plans', plansSchema);
  const plans = catalog.data?.plans.filter(plan => plan.monthly_price_usd !== null) ?? [];
  return <section className="container landing-section landing-split" id="plans">
    <div className="section-intro"><h2>Free during the beta.</h2><p>These prices are a proposal. Payments are switched off, and nobody is charged.</p><Link className="button secondary" to="/pricing">Compare plans</Link></div>
    <div><ErrorNotice error={catalog.error} retry={catalog.reload} />{!!plans.length && <table className="plan-table"><thead><tr><th scope="col">Plan</th><th scope="col">Proposed price</th><th scope="col">Checks a month</th><th scope="col">History</th></tr></thead>
      <tbody>{plans.map(plan => <tr key={plan.code}><th scope="row">{plan.code}</th><td>{plan.monthly_price_usd ? `$${plan.monthly_price_usd} a month` : 'Free'}</td><td>{plan.limits.analyses_per_month.toLocaleString()}</td><td>{plan.limits.retention_days} days</td></tr>)}</tbody></table>}</div>
  </section>;
}

export default function Landing() {
  const demo = useDemo('public_ssh');
  return <>
    <section className="landing-hero container">
      <div className="landing-intro">
        <h1>See what your Terraform changes make reachable before you merge.</h1>
        <div><p>{brand.name} compares your Terraform before and after a change. It shows any new path from the internet to your data, and gives one clear decision.</p>
          <div className="button-row"><Link className="button primary large" to="/demo">Try the live demo</Link><Link className="button secondary large" to="/guide#first">Check your own change</Link></div></div>
      </div>
      <LandingDemo demo={demo} />
    </section>
    <Answers />
    <VerifiedFix report={demo.risky} />
    <section className="container landing-section landing-answer" id="how-it-works">
      <div><h2>One answer on every pull request.</h2>
        <div className="check-card" role="img" aria-label={`Example GitHub check: ${brand.name} failed, one new path to sensitive data`}>
          <p><GitPullRequest size={20} aria-hidden="true" /><strong>Allow SSH for debugging</strong></p>
          <p><Ban size={20} aria-hidden="true" /><span><strong>{brand.name}</strong><small>1 new path to sensitive data</small></span><span className="check-state">Failed</span></p>
        </div>
        <p className="landing-note">One check and one comment, updated when you push again. Make the check required in GitHub to stop a merge.</p>
        <Link className="text-link" to="/guide#actions">Set up GitHub Actions</Link></div>
      <ul className="answer-list">{VERDICTS.map(item => <li key={item.name} className={item.kind}><item.icon size={30} strokeWidth={1.8} aria-hidden="true" /><span><strong>{item.name}</strong>{item.text}</span></li>)}</ul>
    </section>
    <section className="container landing-section landing-split" id="assistants">
      <div className="section-intro"><h2>Your AI writes the Terraform. Let something else check it.</h2>
        <p>A coding assistant can start the same check on your machine before it opens a pull request. The assistant asks, the rules decide, and your files stay with you.</p>
        <Link className="text-link" to="/guide#assistants">Connect Claude Code, Codex or Cursor</Link></div>
      <div><h3 className="code-title">Connect Claude Code</h3><CodeBlock code={ASSISTANT} label="Claude Code command" />
        <h3 className="code-title">Or run it yourself</h3><CodeBlock code={COMPARE} label="comparison command" /></div>
    </section>
    <section className="container landing-section" id="coverage"><div className="section-intro"><h2>Know what is checked, and what is not.</h2><p>Every report lists its own gaps. When something important cannot be read, the answer is REVIEW REQUIRED, never a guess.</p></div>
      <div className="coverage-lists">
        <div><h3>Checked today (AWS)</h3><ul>{COVERED.map(item => <li key={item}><Check size={19} aria-hidden="true" />{item}</li>)}</ul></div>
        <div className="not"><h3>Not checked, or only in part</h3><ul>{NOT_COVERED.map(item => <li key={item}><Minus size={19} aria-hidden="true" />{item}</li>)}</ul></div>
      </div></section>
    <section className="trust-band"><div className="container"><h2>Your cloud stays untouched.</h2>
      <ul><li><Check size={20} aria-hidden="true" />No AWS keys</li><li><Check size={20} aria-hidden="true" />No code from your repository is run</li><li><Check size={20} aria-hidden="true" />Nothing is deployed</li></ul></div></section>
    <PricePreview />
    <section className="container landing-section landing-faq"><h2>Questions</h2>
      <div className="faq">{FAQ.map(([question, answer]) => <details key={question}><summary>{question}</summary><p>{answer}</p></details>)}</div>
    </section>
    <section className="container landing-end"><h2>See what one line can open.</h2><Link className="button primary large" to="/demo">Try the live demo<ArrowRight size={18} aria-hidden="true" /></Link><p>No sign-in needed.</p></section>
  </>;
}
