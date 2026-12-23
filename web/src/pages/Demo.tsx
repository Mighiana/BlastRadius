import { useState } from 'react';
import { scenariosSchema, type Stage } from '../api';
import { useResource } from '../hooks';
import { ExamplePicker, SimulationNote, StageAction, StageStatus, StageSwitch, useDemo } from '../components/DemoWorkbench';
import { ReportView } from '../components/ReportView';
import { ErrorNotice, Loading, PageHeading } from '../components/UI';

const CAUSE: Record<string, string> = { network: 'Network exposure', identity: 'Identity & permissions' };

export default function Demo() {
  const [scenario, setScenario] = useState('public_ssh');
  const scenarios = useResource('/api/demo/scenarios', scenariosSchema);
  const demo = useDemo(scenario);
  const examples = [...(scenarios.data?.scenarios ?? [])].sort((a, b) => Number(b.id === 'public_ssh') - Number(a.id === 'public_ssh'))
    .map(item => ({ id: item.id, title: item.title, kind: CAUSE[item.root_cause] ?? 'Sensitive storage' }));
  const go = (stage: Stage) => demo.setStage(stage);
  const toolbar = <><ExamplePicker examples={examples} value={scenario} onChange={id => { setScenario(id); go('risky'); }} /><StageSwitch stage={demo.stage} onChange={go} /></>;
  const action = <StageAction stage={demo.stage} loading={demo.loading} onChange={go} />;
  return <div className="container page demo-page">
    <PageHeading title="Watch a risky change get blocked.">Follow the path, then apply the fix.</PageHeading>
    <ErrorNotice error={scenarios.error} retry={scenarios.reload} />
    <StageStatus stage={demo.stage} report={demo.report} loading={demo.loading} />
    {demo.report ? <div aria-busy={demo.loading} className={demo.loading ? 'wb-pending' : undefined}><ReportView key={scenario} report={demo.report} toolbar={toolbar} action={action} footer={<><SimulationNote />{demo.report.demo?.remediation_kind === 'reviewed_fixture' && <p>{demo.report.demo.note}</p>}</>} dock reference={demo.reference} /></div>
      : <section className="wb" aria-label="Demo"><div className="wb-toolbar">{toolbar}</div><div className="wb-blank">
        {demo.error ? <ErrorNotice error={demo.error} retry={demo.reload} /> : <Loading>Tracing the path in this example…</Loading>}</div></section>}
    <p className="footnote">Each stage is computed by the Python engine from controlled Terraform examples. No AWS credentials, provider execution or cloud changes.</p>
  </div>;
}
