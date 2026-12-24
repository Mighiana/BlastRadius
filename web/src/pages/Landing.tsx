import { ArrowRight, Ban, Check, CircleAlert, CircleCheck, Database, FileCode2, GitPullRequest, KeyRound, Terminal } from 'lucide-react';
import { Link } from 'react-router-dom';
import { brand } from '../brand';
import { SimulationNote, StageAction, StageStatus, StageSwitch, useDemo } from '../components/DemoWorkbench';
import { PathWorkbench } from '../components/PathWorkbench';
import { ErrorNotice, Loading } from '../components/UI';

function LandingDemo() {
  const demo = useDemo('public_ssh');
  const toolbar = <><p className="wb-title"><FileCode2 size={22} aria-hidden="true" /><span>Public SSH exposure</span><small>Interactive demo</small></p><StageSwitch stage={demo.stage} onChange={demo.setStage} /></>;
  const footer = <><SimulationNote /><Link className="text-link" to="/demo">Open the full demo<ArrowRight size={17} aria-hidden="true" /></Link></>;
  return <div className="product-preview">
    <StageStatus stage={demo.stage} report={demo.report} loading={demo.loading} />
    {demo.report ? <div aria-busy={demo.loading} className={demo.loading ? 'wb-pending' : undefined}><PathWorkbench report={demo.report} toolbar={toolbar} footer={footer} reference={demo.reference}
      action={<StageAction stage={demo.stage} loading={demo.loading} onChange={demo.setStage} />} /></div>
      : <section className="wb" aria-label="Interactive demo"><div className="wb-toolbar">{toolbar}</div><div className="wb-blank">
        {demo.error ? <ErrorNotice error={demo.error} retry={demo.reload} /> : <Loading>Tracing the path in this example…</Loading>}</div><div className="wb-footer">{footer}</div></section>}
  </div>;
}

const VERDICTS = [
  { kind: 'block', icon: Ban, name: 'BLOCK CHANGE', text: 'Opens a new path to sensitive data.' },
  { kind: 'review', icon: CircleAlert, name: 'REVIEW REQUIRED', text: 'Something needs a human look.' },
  { kind: 'safe', icon: CircleCheck, name: 'SAFE TO MERGE', text: 'No new path found.' },
];
const FAQ = [
  ['Does SAFE TO MERGE mean my infrastructure is secure?', `No. It means this change adds no new blocking finding that ${brand.name} can model. Older exposure may remain, and every report lists what could not be checked.`],
  ['What happens to uploaded files?', 'The demo uses fixed examples and stores nothing. Workspace reports are stored and can include parts of your Terraform, so never upload secrets. To keep everything on your machine, use the command line.'],
  ['Is a path proof of an attack?', 'No. A path is evidence to review: it shows how your configuration connects, not that someone has used it.'],
];

export default function Landing() {
  return <>
    <section className="landing-hero container">
      <div className="landing-intro">
        <h1>Stop risky Terraform changes <span>before they merge.</span></h1>
        <div><p>{brand.name} checks each pull request and shows when a change opens a path from the internet to your data.</p>
          <div className="button-row"><Link className="button primary large" to="/demo">Try the live demo<ArrowRight size={18} aria-hidden="true" /></Link><Link className="button secondary large" to="/guide#github"><GitPullRequest size={18} aria-hidden="true" />GitHub setup guide</Link></div></div>
      </div>
      <LandingDemo />
    </section>
    <section className="container landing-section landing-answer" id="how-it-works">
      <div><h2>One clear answer on every pull request.</h2>
        <div className="check-card" role="img" aria-label={`Example GitHub check: ${brand.name} failed, one new path to sensitive data, merging is blocked`}>
          <p><GitPullRequest size={20} aria-hidden="true" /><strong>Allow SSH for debugging</strong></p>
          <p><Ban size={20} aria-hidden="true" /><span><strong>{brand.name}</strong><small>1 new path to sensitive data</small></span><span className="check-state">Failed</span></p>
        </div></div>
      <ul className="answer-list">{VERDICTS.map(item => <li key={item.name} className={item.kind}><item.icon size={30} strokeWidth={1.8} aria-hidden="true" /><span><strong>{item.name}</strong>{item.text}</span></li>)}</ul>
    </section>
    <section className="container landing-section"><h2>Finds the mistakes that expose data.</h2>
      <div className="catch-grid">
        <article><Terminal size={30} strokeWidth={1.6} aria-hidden="true" /><h3>Open SSH and RDP</h3><p>A server login anyone can reach.</p></article>
        <article><KeyRound size={30} strokeWidth={1.6} aria-hidden="true" /><h3>Too much access</h3><p>Roles that can read more than they need.</p></article>
        <article><Database size={30} strokeWidth={1.6} aria-hidden="true" /><h3>Public storage</h3><p>Sensitive S3 buckets open to the world.</p></article>
      </div>
    </section>
    <section className="trust-band"><div className="container"><h2>Your cloud stays untouched.</h2>
      <ul><li><Check size={20} aria-hidden="true" />No AWS keys</li><li><Check size={20} aria-hidden="true" />No code from your repository is run</li><li><Check size={20} aria-hidden="true" />Nothing is deployed</li></ul></div></section>
    <section className="container landing-section landing-faq"><h2>Good to know</h2>
      <div className="faq">{FAQ.map(([question, answer]) => <details key={question}><summary>{question}</summary><p>{answer}</p></details>)}</div>
    </section>
    <section className="container landing-end"><h2>See what one line can open.</h2><Link className="button primary large" to="/demo">Try the live demo<ArrowRight size={18} aria-hidden="true" /></Link><p>No sign-in needed.</p></section>
  </>;
}
