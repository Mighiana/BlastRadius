import { Ban, Bot, Check, CircleAlert, CircleCheck, FileCode2, GitCommitHorizontal, GitPullRequest, ShieldCheck, UserRound } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { Report } from '../api';
import { brand } from '../brand';
import { StageAction, StageStatus, StageSwitch, useDemo } from '../components/DemoWorkbench';
import { PathWorkbench } from '../components/PathWorkbench';
import { Decision, ErrorNotice, Loading } from '../components/UI';
import { demoLink, shownChange, useScenarios } from '../scenarios';
import projects from '../typicalProjects.json';

type Demo = ReturnType<typeof useDemo>;

function LandingDemo({ demo }: { demo: Demo }) {
  const toolbar = <><p className="wb-title"><FileCode2 size={22} aria-hidden="true" /><span>Public SSH exposure</span><small>Interactive demo</small></p><StageSwitch stage={demo.stage} onChange={demo.setStage} /></>;
  const footer = <><p>An example. A path is evidence to review, not proof of an attack.</p><Link className="text-link" to="/demo">Open the full demo</Link></>;
  return <div className="product-preview">
    <StageStatus stage={demo.stage} report={demo.report} loading={demo.loading} />
    {demo.report ? <div aria-busy={demo.loading} className={demo.loading ? 'wb-pending' : undefined}><PathWorkbench brief report={demo.report} toolbar={toolbar} footer={footer} reference={demo.reference}
      action={<StageAction stage={demo.stage} loading={demo.loading} onChange={demo.setStage} />} /></div>
      : <section className="wb" aria-label="Interactive demo"><div className="wb-toolbar">{toolbar}</div><div className="wb-blank">
        {demo.error ? <ErrorNotice error={demo.error} retry={demo.reload} /> : <Loading>Tracing the path in this example…</Loading>}</div><div className="wb-footer">{footer}</div></section>}
  </div>;
}

const VERDICTS = [
  { kind: 'block', icon: Ban, name: 'BLOCK CHANGE', text: 'A new path to sensitive data.', example: 'public_bucket' },
  { kind: 'review', icon: CircleAlert, name: 'REVIEW REQUIRED', text: 'A person should look first.', example: 'public_database' },
  { kind: 'safe', icon: CircleCheck, name: 'SAFE TO MERGE', text: 'Nothing new in the parts we check.', example: 'instance_size' },
];

/** One real example for each answer. An example is shown only while the engine still gives it that answer. */
function Answers() {
  const { scenarios, error, reload } = useScenarios();
  return <section className="container landing-section" id="examples">
    <h2>One line changes. You get one answer.</h2>
    <ul className="answer-list">{VERDICTS.map(item => {
      const example = scenarios.find(entry => entry.id === item.example && entry.decision === item.name);
      return <li key={item.name} className={item.kind}><item.icon size={30} strokeWidth={1.8} aria-hidden="true" />
        <div><strong>{item.name}</strong><p>{item.text}</p>
          {example && <Link to={demoLink(example.id)}><span>{example.title}</span><code>{shownChange(example.change)}</code></Link>}</div></li>;
    })}</ul>
    <ErrorNotice error={error} retry={reload} />
    <Link className="text-link" to="/demo">{scenarios.length ? `See all ${scenarios.length} examples` : 'See the examples'}</Link>
  </section>;
}

/** The numbers are checked against the engine by tests/test_typical_projects.py. */
function TypicalProjects() {
  return <section className="container landing-section typical" id="typical-projects">
    <div className="section-intro"><h2>Tested on typical projects.</h2>
      <p>We wrote four AWS projects and made everyday edits to them.</p></div>
    <table><thead><tr><th scope="col">Project</th><th scope="col">Harmless edits marked safe</th><th scope="col">Risky edits caught</th></tr></thead>
      <tbody>{projects.map(item => <tr key={item.id}><th scope="row">{item.name}<small>{item.parts}</small></th>
        <td>{item.passed} of {item.harmless}</td><td>{item.risky} of {item.risky}</td></tr>)}</tbody></table>
    <p className="typical-note">Caught means BLOCK CHANGE or REVIEW REQUIRED. Your project can give other results.</p>
  </section>;
}

/** The same two edits as in the example above, seen as history. */
function PastChanges({ report }: { report: Report | undefined }) {
  const after = report?.remediation.verification?.decision;
  return <section className="container landing-section landing-pr landing-past" id="past-changes">
    <div className="section-intro"><h2>Try it on changes you already merged.</h2>
      <p>One command checks your last 50 Terraform changes and shows what it would have stopped. Nothing leaves your computer.</p>
      <Link className="text-link" to="/guide#replay">Check your past changes</Link></div>
    {report && after && <ol className="check-card" role="list" aria-label="Example history">
      <li><GitCommitHorizontal size={20} aria-hidden="true" /><span><strong>Close SSH again</strong><Decision decision={after} /></span></li>
      <li><GitCommitHorizontal size={20} aria-hidden="true" /><span><strong>Allow SSH for debugging</strong><Decision decision={report.decision} /></span></li>
    </ol>}
  </section>;
}

function PullRequest({ report }: { report: Report | undefined }) {
  const check = report?.remediation.verification;
  const lines = report?.remediation.diff.split('\n').filter(line => /^[+-][^+-]/.test(line)) ?? [];
  const checked = !!check?.decision && !!lines.length;
  return <section className="landing-band" id="how-it-works"><div className="container landing-pr">
    <div className="section-intro"><h2>On your pull request, with a fix.</h2>
      <p>Simple fixes are tested on a copy. Your files are not edited. Make the check required in GitHub to stop a bad merge.</p>
      <Link className="text-link" to="/guide#actions">Set up GitHub</Link></div>
    <div className="check-card" role="group" aria-label="Example pull request">
      <p><GitPullRequest size={20} aria-hidden="true" /><strong>Allow SSH for debugging</strong></p>
      <p className="failed"><Ban size={20} aria-hidden="true" /><span><strong>{brand.name}</strong><small>1 new path to sensitive data</small></span><span className="check-state">Failed</span></p>
      {checked && <div className="check-fix" role="group" aria-label="Checked fix"><pre><code>{lines.map((line, index) => <span key={index} className={line[0] === '+' ? 'now' : 'old'}>{`${line[0]} ${line.slice(1).trim()}`}{'\n'}</span>)}</code></pre>
        <p>Checked again <Decision decision={check.decision!} /></p></div>}
    </div>
  </div></section>;
}

function Assistant({ report }: { report: Report | undefined }) {
  const fixed = report?.remediation.verification?.decision;
  const fix = report?.remediation.diff.split('\n').filter(line => /^[+-][^+-]/.test(line)) ?? [];
  const line = (sign: string) => fix.find(text => text[0] === sign)?.slice(1).trim();
  return <section className="container landing-section landing-pr landing-assistant">
    <div className="section-intro"><h2>Your AI writes. {brand.name} checks.</h2>
      <p>Claude Code, Codex or Cursor can ask for a check before they open a pull request. Fixed rules decide, not the AI.</p>
      <Link className="text-link" to="/guide#assistants">Connect your assistant</Link></div>
    {report && fixed && <ol className="check-card" role="list" aria-label="Example with an AI assistant">
      <li><UserRound size={20} aria-hidden="true" /><span><strong>You</strong>Open SSH so I can debug.</span></li>
      <li><Bot size={20} aria-hidden="true" /><span><strong>Assistant</strong><code>{line('-')}</code></span></li>
      <li><ShieldCheck size={20} aria-hidden="true" /><span><strong>{brand.name}</strong><Decision decision={report.decision} /></span></li>
      <li><Bot size={20} aria-hidden="true" /><span><strong>Assistant</strong><code>{line('+')}</code></span></li>
      <li><ShieldCheck size={20} aria-hidden="true" /><span><strong>{brand.name}</strong><Decision decision={fixed} /></span></li>
    </ol>}
  </section>;
}

const FAQ = [
  ['Does SAFE TO MERGE mean my infrastructure is secure?', 'No. It means this change adds nothing new in the parts we check. Older problems may remain.'],
  ['Does an AI make the decision?', 'No. Fixed rules decide, so the same input gives the same answer. An AI assistant can ask for a check, but it cannot change the result.'],
  ['What happens to uploaded files?', 'The demo stores nothing. Workspace reports are stored and can include parts of your Terraform, so never upload secrets. With the command line everything stays on your machine.'],
];

export default function Landing() {
  const demo = useDemo('public_ssh');
  return <>
    <section className="landing-hero container">
      <div className="landing-intro">
        <h1>See what your Terraform changes make reachable before you merge.</h1>
        <div><p>{brand.name} reads your AWS Terraform and flags new paths from the internet to data marked sensitive before you merge.</p>
          <div className="button-row"><Link className="button primary large" to="/demo">Try the live demo</Link><Link className="button secondary large" to="/dashboard">Check your own change</Link></div></div>
      </div>
      <LandingDemo demo={demo} />
    </section>
    <Answers />
    <TypicalProjects />
    <PastChanges report={demo.risky} />
    <PullRequest report={demo.risky} />
    <Assistant report={demo.risky} />
    <section className="trust-band"><div className="container"><div><h2>Your cloud stays untouched.</h2>
      <p>Some parts of AWS are not checked yet. <Link className="inline-link" to="/guide#model">See what is covered</Link></p></div>
      <ul><li><Check size={20} aria-hidden="true" />No AWS keys</li><li><Check size={20} aria-hidden="true" />No code from your repository is run</li><li><Check size={20} aria-hidden="true" />Nothing is deployed</li></ul></div></section>
    <section className="container landing-section landing-faq"><h2>Questions</h2>
      <div className="faq">{FAQ.map(([question, answer]) => <details key={question}><summary>{question}</summary><p>{answer}</p></details>)}</div>
    </section>
    <section className="container landing-end"><h2>See what one line can open.</h2><Link className="button primary large" to="/demo">Try the live demo</Link><p>Free during the beta. No sign-in needed. <Link className="inline-link" to="/pricing">Planned prices</Link></p></section>
  </>;
}
