import { useState, type ReactNode } from 'react';
import { ArrowRight, Boxes, ChevronDown, Download, Gauge, GitCompare, ScanSearch, ShieldCheck, TriangleAlert, Wrench } from 'lucide-react';
import { download, exportReport, type Report } from '../api';
import { filePrefix } from '../brand';
import { ErrorNotice } from './UI';
import { PathWorkbench } from './PathWorkbench';
import { ResourceExplorer } from './ResourceExplorer';
import { changePairs, decisionKind, primaryPath, splitChange, type ChangePair } from './reportModel';
import type { Path } from './pathModel';
import { CODE_HELP, CODE_LABEL, UNSUPPORTED_RESOURCE_HELP, blockingDiagnosticGroups, unsupportedBreakdown, type Diagnostic } from './diagnostics';

type SectionId = 'remediation' | 'report-change' | 'report-resources' | 'report-coverage' | 'report-score' | 'report-export';

const FIX_TITLE = {
  verified: 'Fix checked: safe to merge',
  partial: 'This patch helps, but does not solve everything',
  unresolved: 'This patch does not solve the problem',
};

function FixCheck({ check }: { check: NonNullable<Report['remediation']['verification']> }) {
  const Icon = check.status === 'verified' ? ShieldCheck : TriangleAlert;
  return <div className="notice fix-check" data-status={check.status}>
    <Icon size={20} aria-hidden="true" />
    <div><strong>{FIX_TITLE[check.status]}</strong><p>{check.summary}</p>
      {check.critical_paths_before > 0 && check.decision && <p>Critical paths: {check.critical_paths_before} before the patch, {check.critical_paths_after} after it.</p>}</div>
  </div>;
}

export function ReportView({ report, jobId, toolbar, action, footer, dock, reference, nextStep }: {
  report: Report; jobId?: string; toolbar?: ReactNode; action?: ReactNode; footer?: ReactNode; dock?: boolean;
  reference?: { path: Path | undefined; pairs: ChangePair[] | null }; nextStep?: ReactNode;
}) {
  // An incomplete analysis is only honest if its gaps are in view.
  const [open, setOpen] = useState<SectionId | null>(report.analysis_complete === false ? 'report-coverage' : null);
  const [error, setError] = useState<Error | null>(null);
  const [exporting, setExporting] = useState(false);
  const sarifAvailable = !!report.reports.sarif;
  const elsewhere = report.reviewed_elsewhere ?? [];
  const sentElsewhere = report.decision === 'SAFE TO MERGE' && report.analysis_complete === false
    && !report.change_analysis_complete && !!report.places_to_look?.length
    && report.places_to_look.every(place => !!place.provider && elsewhere.includes(place.provider))
    && !report.nothing_to_analyze && report.score.delta >= 0 && !report.before.paths_truncated && !report.after.paths_truncated
    && !(report.new_public_ingress ?? []).some(item => item.outcome !== 'note')
    && ![report.new_findings ?? [], report.new_attack_paths, report.new_critical_paths, report.newly_exposed, report.newly_reachable_sensitive].some(list => list.length);
  const unexplained = report.analysis_complete === false && report.change_analysis_complete !== true && report.decision === 'SAFE TO MERGE';
  if (elsewhere.length ? !sentElsewhere : unexplained) {
    return <ErrorNotice error={new Error('The analysis result is inconsistent. Submit a new analysis.')} />;
  }
  async function exportAs(format: 'json' | 'markdown' | 'sarif') {
    if (format === 'sarif' && !sarifAvailable) return;
    setError(null); setExporting(true);
    try {
      if (jobId) await exportReport(jobId, format, filePrefix);
      else download(format === 'markdown' ? report.reports.markdown : JSON.stringify(format === 'sarif' ? report.reports.sarif : report, null, 2),
        `${filePrefix}-demo.${format === 'markdown' ? 'md' : format}`, format === 'markdown' ? 'text/markdown' : 'application/json');
    } catch (err) { setError(err instanceof Error ? err : new Error('Export failed.')); }
    finally { setExporting(false); }
  }
  const diagnosticGroups = blockingDiagnosticGroups(report.diagnostics);
  const blockingDiagnostics = diagnosticGroups.flatMap(([, diagnostics]) => diagnostics);
  const modelNotes = report.diagnostics.filter(diagnostic => diagnostic.blocks_analysis !== true);
  function unsupportedSummaries(diagnostics: Diagnostic[]) {
    const { moduleAddresses, types } = unsupportedBreakdown(diagnostics);
    const summaries: Array<[string, string]> = [];
    if (moduleAddresses.length) {
      const shown = moduleAddresses.slice(0, 8).join(', ');
      const remaining = moduleAddresses.length - Math.min(moduleAddresses.length, 8);
      summaries.push([
        `${moduleAddresses.length} resources at module or indexed addresses not modeled: ${shown}${remaining ? ` +${remaining} more` : ''}`,
        'Resources inside modules or created with count/for_each are not expanded, even when the type is supported.',
      ]);
    }
    if (types.length) {
      const shown = types.slice(0, 8).join(', ');
      const remaining = types.length - Math.min(types.length, 8);
      summaries.push([
        `${types.length} resource types outside coverage: ${shown}${remaining ? ` +${remaining} more` : ''}`,
        UNSUPPORTED_RESOURCE_HELP,
      ]);
    }
    return summaries;
  }
  const pairs = report.demo?.stage === 'safe' ? null : changePairs(report.responsible_changes);
  const atLeast = report.analysis_complete === false;
  const metrics: Array<[number, string, string]> = [
    [report.new_critical_paths.length, 'New critical paths', `${report.new_attack_paths.length} total new paths · ${report.removed_critical_paths.length} critical removed`],
    [report.newly_reachable_sensitive.length, 'New sensitive reachability', 'Newly reachable sensitive resources'],
    [report.newly_exposed.length, 'New exposed resources', `${report.before.risk_level} → ${report.after.risk_level}`],
  ];
  const explanation = primaryPath(report)?.explanation;
  function showFix() {
    setOpen('remediation');
    requestAnimationFrame(() => document.getElementById('remediation')?.scrollIntoView({ block: 'start' }));
  }
  function section(id: SectionId, icon: ReactNode, title: string, content: ReactNode) {
    const expanded = open === id;
    return <>
      <button type="button" className="wb-detail" aria-expanded={expanded} aria-controls={id} onClick={() => setOpen(expanded ? null : id)}>{icon}{title}<ChevronDown size={17} aria-hidden="true" /></button>
      <section id={id} className="wb-detail-panel" aria-label={title} hidden={!expanded}>{content}</section>
    </>;
  }
  function diagnosticList(diagnostics: Diagnostic[]) {
    const phaseLabel = (phase?: string) => phase === 'before' ? 'Before files' : phase === 'after' ? 'After files' : phase;
    return <ul className="findings">{diagnostics.map((d, i) => <li key={i}><strong>{CODE_LABEL[d.code] ?? d.code}</strong><p>{d.message}</p>{d.phase && <p>{phaseLabel(d.phase)}: <code>{d.resource}</code>{d.attribute && ` · ${d.attribute}`}{d.source_file && ` · ${d.source_file}`}</p>}</li>)}</ul>;
  }
  const reviewAction = !action && jobId !== undefined && decisionKind(report.decision) === 'block'
    ? <button type="button" className="button primary" onClick={showFix}><Wrench size={18} aria-hidden="true" />See the fix</button> : undefined;
  return <div className="report-stack">
    <PathWorkbench report={report} toolbar={toolbar} action={action ?? reviewAction} footer={footer} dock={dock} reference={reference} />
    {report.decision === 'SAFE TO MERGE' && !report.nothing_to_analyze && report.demo?.stage !== 'safe' && <p className="muted">This answer is about the change. It does not cover passwords in the files, costs or what your program does. <a className="inline-link" href="/guide#model">What is checked, and what is not</a></p>}
    <div className="wb-details">
      {section('remediation', <Wrench size={20} aria-hidden="true" />, 'How to fix it', <>
        <p className="muted">Proposed Terraform edits require review. Downloads do not change your infrastructure.</p>
        {report.demo?.remediation_kind === 'reviewed_fixture' && <div className="notice">{report.demo.note}</div>}
        {report.remediation.recommendations.map((item, i) => <details className="recommendation" key={`${item.resource}-${i}`} open={i === 0}>
          <summary>{item.title}</summary><p>{item.detail}</p><code>{item.resource}</code>
          <div className="code-pair"><div><h3>Current</h3><pre><code>{item.current}</code></pre></div><div><h3>Recommended</h3><pre><code>{item.recommended}</code></pre></div></div>
        </details>)}
        {!report.remediation.recommendations.length && <p>Nothing to fix.</p>}
        {report.remediation.can_autofix && report.remediation.verification && <FixCheck check={report.remediation.verification} />}
        {report.remediation.can_autofix && <details id="remediation-patch"><summary>Inspect supported patch</summary><pre><code>{report.remediation.diff}</code></pre>
          <button className="button secondary" onClick={() => download(report.remediation.diff, `${filePrefix}.patch`, 'text/plain')}><Download size={16} aria-hidden="true" />Download patch</button>
          <p className="muted">{report.remediation.verification
            ? 'If the patch adds 10.0.0.0/24, replace it with your own private range. After you edit anything, submit another analysis.'
            : 'Merge the patch into your candidate files and submit another analysis to verify the result.'}</p>
        </details>}</>)}
      {section('report-change', <GitCompare size={20} aria-hidden="true" />, 'What changed', <>
        <ul className="hero-metrics" aria-label="Change in the model">{metrics.map(([count, label, detail]) => <li key={label} className={count ? 'hit' : ''}>
          <strong>{atLeast && <><span aria-hidden="true">≥</span><span className="sr-only">at least </span></>}{count}</strong><span>{label}</span><small>{detail}</small></li>)}</ul>
        {!!report.new_public_ingress?.length && <><h3>New public ingress</h3><ul className="findings">{report.new_public_ingress.map(item =>
          <li key={item.summary}><strong>{item.outcome === 'block' ? 'Blocked' : item.outcome === 'review' ? 'Needs review' : 'Below the review limit'}:</strong> {item.summary}</li>)}</ul></>}
        {explanation && <><h3>The path in words</h3><p>{explanation}</p></>}
        <h3>Source changes</h3>
        {pairs && <ChangeLines pairs={pairs} />}
        {report.responsible_changes.map(change => <details key={change.file}><summary>{change.file}</summary><pre className="diff"><code>{change.diff}</code></pre></details>)}
        {!report.responsible_changes.length && <p className="muted">No HCL source changes to display. For plan inputs, review modeled changes and relationship evidence.</p>}
        <h3>Newly reachable sensitive resources</h3>
        {report.newly_reachable_sensitive.length ? <ul className="resource-list">{report.newly_reachable_sensitive.map(id => <li key={id}><code>{id}</code></li>)}</ul> : <p className="muted">No newly reachable sensitive resources.</p>}
        <h3>Decision evidence</h3>
        <p className="muted">Reachability is evidence to review, not proof of successful exploitation.</p>
        <ul className="findings">{report.findings.map((finding, index) => <li key={index}><strong>{finding.label}</strong><p>{finding.detail}</p></li>)}</ul></>)}
      {section('report-resources', <Boxes size={20} aria-hidden="true" />, 'All resources', <ResourceExplorer report={report} />)}
      {section('report-coverage', <ScanSearch size={20} aria-hidden="true" />, 'Coverage', <>
        {report.limitations.map(text => <p key={text}>{text}</p>)}
      {report.analysis_complete === false && <div className="why-review">
        <p className="muted">{report.decision === 'BLOCK CHANGE'
          ? 'The change is blocked, and the model also could not fully evaluate it — more paths may exist. Counts are lower bounds.'
          : report.decision === 'SAFE TO MERGE'
            ? `${report.places_to_look?.length ? 'Your policy says that the parts named at the top are reviewed elsewhere. Nothing else in' : 'Nothing in'} your change needs a review. Parts that were already there were not checked. Counts are lower bounds.`
            : report.places_to_look?.length
              ? 'These parts of the project cannot be read. Look first at the places named at the top. Counts are lower bounds.'
              : 'The decision is REVIEW REQUIRED because the model could not fully evaluate this change. Counts are lower bounds.'}</p>
        <h3>{report.decision === 'BLOCK CHANGE' ? 'Coverage gaps in this analysis' : report.decision === 'SAFE TO MERGE' ? 'Parts that were already there and were not checked' : report.places_to_look?.length ? 'Not read in this project' : 'Why this needs review'}</h3>
        <ul>
          {diagnosticGroups.flatMap(([code, diagnostics]) => code === 'UNSUPPORTED_RESOURCE'
            ? unsupportedSummaries(diagnostics).map(([summary, help]) => <li key={`${code}-${summary}`}>
              <strong>{summary}</strong>
              <p>{help}</p>
            </li>)
            : [<li key={code}>
              <strong>{`${diagnostics.length}× ${CODE_LABEL[code] ?? code}`}</strong>
              <p>{CODE_HELP[code] ?? diagnostics[0]?.message ?? code}</p>
            </li>])}
        </ul>
      </div>}
      {blockingDiagnostics.length > 0 && <details open={report.analysis_complete === false}><summary>Coverage diagnostics ({blockingDiagnostics.length})</summary>{diagnosticList(blockingDiagnostics)}</details>}
      {modelNotes.length > 0 && <details><summary>Model limitations and notes ({modelNotes.length})</summary>{diagnosticList(modelNotes)}</details>}</>)}
      {section('report-score', <Gauge size={20} aria-hidden="true" />, 'Scoring', <>
        {(report.nothing_to_analyze || report.new_findings?.some(f => f.kind === 'all_resources_removed')) && <p className="notice warning">{report.nothing_to_analyze ? 'Nothing was analyzed' : 'Every resource was removed'}, so no score applies.</p>}
        {!report.nothing_to_analyze && <p className="score-line"><span>Score</span><span>{report.score.before}</span><ArrowRight size={16} aria-hidden="true" /><strong>{report.score.after}<small>/100</small></strong><small><span className={report.score.delta < 0 ? 'danger-text' : ''}>{report.score.delta > 0 ? '+' : ''}{report.score.delta} points</span> · Rough guide, not a guarantee</small></p>}
        <div className="code-pair">{(['before', 'after'] as const).map(key => <div key={key}><h3>{key === 'before' ? 'Before' : 'After'}: {report[key].score}/100</h3><ul className="findings">{report[key].score_breakdown.map(item => <li key={item.finding}>{item.finding}: {item.points} points ({item.count})</li>)}</ul>{!report[key].score_breakdown.length && <p>No score penalties in this model.</p>}</div>)}</div><p className="muted">Scores start at 100 and subtract capped findings. The score is not a calibrated measure of real-world risk.</p></>)}
      {section('report-export', <Download size={20} aria-hidden="true" />, 'Export', <>
        <p className="muted">Save the decision, path and evidence from this analysis.</p>
        <div className="button-row">{(['json', 'markdown', 'sarif'] as const).map(format =>
        <button className="button secondary" key={format} disabled={exporting || (format === 'sarif' && !sarifAvailable)} aria-describedby={format === 'sarif' && !sarifAvailable ? 'sarif-restriction' : undefined} onClick={() => { void exportAs(format); }}><Download size={16} aria-hidden="true" />{format.toUpperCase()}</button>)}</div>
      {!sarifAvailable && <p className="notice" id="sarif-restriction">SARIF export of a saved report needs the Starter, Team or Enterprise plan. JSON and Markdown are available on Free. Public demo SARIF remains available.</p>}
      <ErrorNotice error={error} /></>)}
    </div>
    <div className="wb-next"><h2>Recommended next step</h2>{nextStep ?? <p>{report.decision === 'BLOCK CHANGE' ? 'Review the changed lines and paths, test any suggested fix, then upload your updated After files for another check.' : 'Review existing exposure and coverage gaps with your team before merging. If you edit the After files, run a new check.'} Export evidence when you need a record for the review.</p>}</div>
  </div>;
}

function ChangeLines({ pairs }: { pairs: ChangePair[] }) {
  return <div className="change-lines">{pairs.map((pair, index) => {
    const parts = splitChange(pair.before, pair.after);
    return <div key={`${pair.file}-${index}`} className="change-line-pair">
      {(index === 0 || pairs[index - 1]?.file !== pair.file) && <small>{pair.file}</small>}
      <code className="line-before"><span className="line-tag">BEFORE</span><span>{parts.prefix}<mark>{parts.before}</mark>{parts.suffix}</span></code>
      <code className="line-after"><span className="line-tag">AFTER</span><span>{parts.prefix}<mark>{parts.after}</mark>{parts.suffix}</span></code>
    </div>;
  })}</div>;
}
