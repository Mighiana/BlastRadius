import { useState } from 'react';
import { ArrowRight, Ban, Check, CircleAlert, CircleCheck, Cpu, Database, FileCode2, GitPullRequest, Globe, KeyRound, Shield, ShieldCheck, Terminal } from 'lucide-react';
import { Link } from 'react-router-dom';

const HOPS = [
  { icon: Globe, name: 'Internet', risky: 'Anyone', fixed: 'Anyone' },
  { icon: Shield, name: 'Security group', risky: 'SSH open to all', fixed: 'Stops here' },
  { icon: Cpu, name: 'Server', risky: 'Reachable', fixed: 'Private' },
  { icon: KeyRound, name: 'IAM role', risky: 'Can read storage', fixed: 'Private' },
  { icon: Database, name: 'Customer data', risky: 'Exposed', fixed: 'Private' },
];

function PathStage() {
  const [stage, setStage] = useState<'risky' | 'fixed'>('risky');
  const risky = stage === 'risky';
  return <figure className={`product-preview stage ${stage}`} aria-label="Example of one Terraform line opening a path from the internet to customer data">
    <div className="stage-top">
      <span className="stage-file"><FileCode2 size={18} aria-hidden="true" />main.tf</span>
      <div className="segmented" role="group" aria-label="Example change">
        <button type="button" aria-pressed={risky} onClick={() => setStage('risky')}>Risky change</button>
        <button type="button" aria-pressed={!risky} onClick={() => setStage('fixed')}>After the fix</button>
      </div>
    </div>
    <div className="stage-verdict" role="status">{risky
      ? <><strong><Ban size={24} aria-hidden="true" />BLOCK CHANGE</strong><span>The internet can now reach customer data.</span></>
      : <><strong><ShieldCheck size={24} aria-hidden="true" />SAFE TO MERGE</strong><span>No new path to customer data.</span></>}</div>
    <code className="stage-line"><span>cidr_blocks = </span><del>{risky ? '["10.0.0.0/24"]' : '["0.0.0.0/0"]'}</del><ArrowRight size={16} aria-label="changed to" /><ins>{risky ? '["0.0.0.0/0"]' : '["10.0.0.0/24"]'}</ins></code>
    <ol className="stage-path" key={stage}>{HOPS.map(hop => <li key={hop.name}>
      <span className="stage-node"><hop.icon size={28} strokeWidth={1.7} aria-hidden="true" /></span>
      <span className="stage-text"><strong>{hop.name}</strong><small>{hop[stage]}</small></span>
    </li>)}</ol>
  </figure>;
}

const VERDICTS = [
  { kind: 'block', icon: Ban, name: 'BLOCK CHANGE', text: 'Opens a new path to sensitive data.' },
  { kind: 'review', icon: CircleAlert, name: 'REVIEW REQUIRED', text: 'Something needs a human look.' },
  { kind: 'safe', icon: CircleCheck, name: 'SAFE TO MERGE', text: 'No new path found.' },
];
const FAQ = [
  ['Does SAFE TO MERGE mean my infrastructure is secure?', 'No. It means this change adds no new blocking finding that BlastRadius can model. Older exposure may remain, and every report lists what could not be checked.'],
  ['What happens to uploaded files?', 'The demo uses fixed examples and stores nothing. Workspace reports are stored and can include parts of your Terraform, so never upload secrets. To keep everything on your machine, use the command line.'],
  ['Is a path proof of an attack?', 'No. A path is evidence to review: it shows how your configuration connects, not that someone has used it.'],
];

export default function Landing() {
  return <>
    <section className="landing-hero container">
      <div className="landing-intro">
        <h1>Stop risky Terraform changes before they merge.</h1>
        <div><p>BlastRadius checks each pull request and shows when a change opens a path from the internet to your data.</p>
          <div className="button-row"><Link className="button primary large" to="/demo">Try the live demo<ArrowRight size={18} aria-hidden="true" /></Link><Link className="button secondary large" to="/guide#github"><GitPullRequest size={18} aria-hidden="true" />GitHub setup guide</Link></div></div>
      </div>
      <PathStage />
    </section>
    <section className="container landing-section landing-answer" id="how-it-works">
      <div><h2>One clear answer on every pull request.</h2>
        <div className="check-card" role="img" aria-label="Example GitHub check: BlastRadius failed, one new path to sensitive data, merging is blocked">
          <p><GitPullRequest size={20} aria-hidden="true" /><strong>Allow SSH for debugging</strong></p>
          <p><Ban size={20} aria-hidden="true" /><span><strong>BlastRadius</strong><small>1 new path to sensitive data</small></span><span className="check-state">Failed</span></p>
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
