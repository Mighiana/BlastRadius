import { Link, useSearchParams } from 'react-router-dom';
import type { Stage } from '../api';
import { ExamplePicker, SimulationNote, StageAction, StageStatus, StageSwitch, useDemo } from '../components/DemoWorkbench';
import { ReportView } from '../components/ReportView';
import { ErrorNotice, Loading, PageHeading } from '../components/UI';
import { useScenarios } from '../scenarios';

const OUTCOME: Record<string, string> = { 'BLOCK CHANGE': 'Blocked', 'REVIEW REQUIRED': 'Needs review', 'SAFE TO MERGE': 'Safe' };

export default function Demo() {
  const [params, setParams] = useSearchParams();
  const requested = params.get('example');
  const catalog = useScenarios();
  const examples = catalog.scenarios.map(item => ({ id: item.id, title: item.title, kind: OUTCOME[item.decision ?? ''] ?? 'Example' }));
  // An unknown example in the address falls back to the first one once the list is known.
  const scenario = requested && /^[a-z_]{1,40}$/.test(requested) && (!catalog.data || examples.some(item => item.id === requested)) ? requested : 'public_ssh';
  const current = catalog.scenarios.find(item => item.id === scenario);
  const demo = useDemo(scenario);
  const go = (stage: Stage) => demo.setStage(stage);
  const pick = (id: string) => {
    setParams(previous => { const next = new URLSearchParams(previous); if (id === 'public_ssh') next.delete('example'); else next.set('example', id); return next; }, { replace: true });
    go('risky');
  };
  const fixable = !current || current.stages.includes('remediated');
  const toolbar = <><ExamplePicker examples={examples} value={scenario} onChange={pick} /><StageSwitch stage={demo.stage} stages={current?.stages} onChange={go} /></>;
  const action = fixable || demo.stage === 'safe' ? <StageAction stage={demo.stage} loading={demo.loading} harmless={!fixable} onChange={go} /> : undefined;
  return <div className="container page demo-page">
    <PageHeading title="Try it on real examples.">Pick a change and see the engine’s own answer.</PageHeading>
    <ErrorNotice error={catalog.error} retry={catalog.reload} />
    <StageStatus stage={demo.stage} report={demo.report} loading={demo.loading} />
    {demo.report ? <div aria-busy={demo.loading} className={demo.loading ? 'wb-pending' : undefined}><ReportView key={scenario} report={demo.report} toolbar={toolbar} action={action} footer={<><SimulationNote />{demo.stage !== 'safe' && demo.report.demo?.remediation_kind === 'reviewed_fixture' && <p>{demo.report.demo.note}</p>}</>} nextStep={<><p>Ready to check your own Terraform? Open a workspace to upload your files, or run the command line tool on your machine.</p><div className="button-row"><Link className="button primary" to="/dashboard">Check your own change</Link><Link className="button secondary" to="/guide">Read the setup guide</Link></div></>} dock reference={demo.reference} /></div>
      : <section className="wb" aria-label="Demo"><div className="wb-toolbar">{toolbar}</div><div className="wb-blank">
        {demo.error ? <ErrorNotice error={demo.error} retry={demo.reload} /> : <Loading>Tracing the path in this example…</Loading>}</div></section>}
    {current?.limit && <p className="footnote"><strong>What this example cannot tell you:</strong> {current.limit}</p>}
    <p className="footnote">Every answer is computed from fixed Terraform examples. No AWS account is involved and nothing is changed.</p>
  </div>;
}
