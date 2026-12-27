import { brand } from '../brand';
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { ChevronRight, CircleHelp, FileCode2, Info, MousePointerClick, Network, Route, ShieldCheck, TriangleAlert, UserCheck, Wrench } from 'lucide-react';
import type { Report } from '../api';
import { describePath, pathChoices, type Path, type PathOrigin } from './pathModel';
import { PathInspector } from './PathInspector';
import { PathLegend, PathMap, PathText, type Selection } from './PathMap';
import { changePairs, decisionKind, matchedRecommendation, namedExposures, splitChange, type ChangePair, type DecisionKind, type Exposure } from './reportModel';
import { blockingDiagnosticGroups, coverageGapChips } from './diagnostics';
import { Decision } from './UI';

const MAX_EXPOSURES = 3;
const MAX_STEPS_IN_A_ROW = 6;
const MIN_PATHS_TO_FILTER = 2;
const DOCK_QUERY = '(min-width: 1280px)';
const CAVEAT: Record<DecisionKind, string> = {
  block: 'Possible way in, found in your code. It is a reason to look, not proof that it can be used.',
  safe: 'This does not prove the infrastructure is secure. Existing exposure and coverage gaps may remain.',
  review: 'A person must review this change. This decision does not prove safety.',
};
const ORIGIN: Record<PathOrigin, string> = { new: 'New', removed: 'Removed', existing: 'Existing', reference: 'Not connected' };

function useDocked(enabled: boolean) {
  const [wide, setWide] = useState(() => window.matchMedia?.(DOCK_QUERY).matches === true);
  useEffect(() => {
    const query = window.matchMedia?.(DOCK_QUERY);
    if (!query?.addEventListener) return;
    const update = () => setWide(query.matches);
    query.addEventListener('change', update);
    return () => query.removeEventListener('change', update);
  }, []);
  return enabled && wide;
}

function Score({ score, kind, empty }: { score: Report['score']; kind: DecisionKind; empty?: boolean }) {
  if (empty) {
    return <div className="wb-score neutral" role="group" aria-label="Score unavailable, nothing was analyzed">
      <div className="wb-ring"><svg viewBox="0 0 80 80" aria-hidden="true"><circle cx="40" cy="40" r="35" /></svg><strong>—</strong></div>
      <p><strong>Score</strong><span>nothing was analyzed</span></p>
    </div>;
  }
  const value = Math.max(0, Math.min(100, score.after));
  const delta = score.delta > 0 ? `+${score.delta}` : String(score.delta);
  // SAFE is about this change. A lower score still means older exposure, so it never gets the green ring. REVIEW is open.
  return <div className={`wb-score ${kind === 'review' || (kind === 'safe' && value < 100) ? 'neutral' : ''}`} role="group" aria-label={`Score ${score.before} to ${score.after}, change ${delta}`}>
    <div className="wb-ring"><svg viewBox="0 0 80 80" aria-hidden="true"><circle cx="40" cy="40" r="35" /><circle className="wb-ring-value" cx="40" cy="40" r="35" pathLength="100" strokeDasharray="100" style={{ strokeDashoffset: 100 - value, opacity: value ? 1 : 0 }} /></svg><strong>{score.after}</strong></div>
    <p><strong>Score</strong><span>{kind === 'review' ? 'only for what could be checked' : 'rough guide, not a guarantee'}</span>{score.delta !== 0 && <span>Was {score.before} ({delta})</span>}</p>
  </div>;
}

function ChangeCode({ pairs }: { pairs: ChangePair[] }) {
  return <span className="wb-diff">{pairs.map((pair, index) => {
    const parts = splitChange(pair.before, pair.after);
    return <span key={index}>
      <code className="old"><span className="sr-only">Before: </span><i aria-hidden="true">−</i>{parts.prefix}<del>{parts.before}</del>{parts.suffix}</code>
      <code className="now"><span className="sr-only">After: </span><i aria-hidden="true">+</i>{parts.prefix}<ins>{parts.after}</ins>{parts.suffix}</code>
    </span>;
  })}</span>;
}

function CoverageFlow({ chips }: { chips: Array<[number, string]> }) {
  return <ol className="coverage-flow" aria-label="Analysis coverage">
    <li><FileCode2 size={18} aria-hidden="true" /><span>Terraform</span></li>
    <li><Network size={18} aria-hidden="true" /><span>Supported relationships modeled</span></li>
    <li className="gap"><CircleHelp size={18} aria-hidden="true" /><span>Unresolved or unsupported</span>
      {chips.length ? <ul>{chips.map(([count, label]) => <li key={label}>{`${count}× ${label}`}</li>)}</ul> : <ul><li>See coverage diagnostics</li></ul>}
    </li>
    <li className="human"><UserCheck size={18} aria-hidden="true" /><span>Human review required</span></li>
  </ol>;
}

const SHOWN_PLACES = 6;
type Place = NonNullable<Report['places_to_look']>[number];

/** The headline names the first places in a sentence. Here they are a list, so only the start of it stays. */
export function shortHeadline(headline: string, places: Place[]) {
  const start = places[0] ? headline.indexOf(`: ${places[0].address}: ${places[0].text}`) : -1;
  return start < 0 ? headline : `${headline.slice(0, start)}.`;
}

/** `elsewhere`: the answer is SAFE, because the team's policy says that others review these parts. */
function Places({ items, headline, elsewhere }: { items: Place[]; headline: string; elsewhere: boolean }) {
  const item = (place: Place) => <li key={`${place.address}-${place.text}`}><code>{place.address}</code><span>{place.text}{place.topic && <small>{place.topic}</small>}</span></li>;
  const rest = items.slice(SHOWN_PLACES);
  return <div className="wb-places" role="group" aria-label={elsewhere ? 'Reviewed elsewhere' : 'Places to look at'}>
    {elsewhere && <p>Not checked here. Your policy says that these parts are reviewed elsewhere:</p>}
    <ul>{items.slice(0, SHOWN_PLACES).map(item)}</ul>
    {rest.length > 0 && <details><summary>{rest.length} more</summary><ul>{rest.map(item)}</ul></details>}
    <p>{headline.endsWith('need no review.') ? 'The other edits in this change need no review. ' : ''}Parts of the project that {brand.name} cannot read are listed under Coverage.</p>
  </div>;
}

function Exposures({ items }: { items: Exposure[] }) {
  const rest = items.length - MAX_EXPOSURES;
  return <div className="wb-exposures">
    <h3><TriangleAlert size={20} aria-hidden="true" />Why this was flagged</h3>
    <ul>{items.slice(0, MAX_EXPOSURES).map(item => <li key={item.title}>
      <div><p className="wb-severity">{item.severity}</p><h4>{item.title}</h4><p>{item.detail}</p>{item.current && <pre><code>{item.current}</code></pre>}</div>
      {item.fix && <div className="wb-exposure-fix"><h4><Wrench size={17} aria-hidden="true" />How to fix it</h4><p>{item.fix}</p></div>}
    </li>)}</ul>
    {rest > 0 && <p className="wb-exposures-note">+{rest} more under “What changed”</p>}
  </div>;
}

/** The answer, the change behind it and one map of the path. Everything shown comes from the report. */
export function PathWorkbench({ report, toolbar, action, footer, dock = false, brief = false, reference }: {
  report: Report; toolbar?: ReactNode; action?: ReactNode; footer?: ReactNode; dock?: boolean;
  /** Homepage only: the answer, the change and the map. The page itself must say what a path does not prove. */
  brief?: boolean;
  /** Demo baseline only: the path and edit of the risky stage, to show what is not connected yet. */
  reference?: { path: Path | undefined; pairs: ChangePair[] | null };
}) {
  const kind = decisionKind(report.decision);
  const baseline = report.demo?.stage === 'safe';
  const incomplete = report.analysis_complete === false;
  const choices = useMemo(() => pathChoices(report, reference?.path), [report, reference?.path]);
  const [choiceKey, setChoiceKey] = useState('');
  const origins = (['new', 'removed', 'existing'] as const).filter(origin => choices.some(item => item.origin === origin));
  const [filter, setFilter] = useState<PathOrigin | 'all'>('all');
  const shownChoices = filter === 'all' ? choices : choices.filter(item => item.origin === filter);
  const choice = shownChoices.find(item => item.key === choiceKey) ?? shownChoices[0] ?? choices[0];
  const described = useMemo(() => choice && describePath(report, choice.path), [report, choice]);
  const [selection, setSelection] = useState<Selection | null>(null);
  const opener = useRef<HTMLElement | null>(null);
  const docked = useDocked(dock);

  const [seen, setSeen] = useState(report);
  const [changing, setChanging] = useState(false);
  if (seen !== report) { setSeen(report); setSelection(null); setChoiceKey(''); setFilter('all'); setChanging(true); }
  useEffect(() => {
    if (!changing) return;
    const timer = setTimeout(() => setChanging(false), 400);
    return () => clearTimeout(timer);
  }, [changing, report]);

  const close = useCallback(() => {
    setSelection(null);
    // The dialog closes when it unmounts, so give focus back after that.
    requestAnimationFrame(() => opener.current?.focus({ preventScroll: true }));
  }, []);
  const select = (next: Selection, element: HTMLElement) => { opener.current = element; setSelection(next); };

  const pairs = baseline ? null : changePairs(report.responsible_changes);
  const shownPairs = pairs?.slice(0, 2) ?? [];
  const files = [...new Set((pairs ?? []).map(pair => pair.file))];
  const cause = described ? described.links.findIndex(link => link.state === 'new' || link.state === 'removed') : -1;
  const chips = coverageGapChips(blockingDiagnosticGroups(report.diagnostics));
  const reachesData = report.after.attack_paths.some(path => path.reaches_sensitive);
  const existing = report.after.attack_paths.length;
  const places = baseline ? [] : report.places_to_look ?? [];
  const title = baseline && !reachesData ? 'No modeled path from the internet to sensitive data before this change.' : shortHeadline(report.headline, places);
  const unreachable = incomplete ? 'No modeled internet path' : 'Not reachable from the internet';
  const hasNewPath = report.new_attack_paths.length > 0;

  const exposures = baseline ? [] : namedExposures(report);
  const raised = report.findings.filter(finding => finding.delta > 0);
  const caveat = kind === 'block' && !hasNewPath
    ? `${exposures.length ? 'This setting is a risk on its own, without a full attack path.' : 'Blocked by policy, without a new attack path.'} Evidence to review, not proof of exploitability.`
    : CAVEAT[kind];

  const code = pairs ? <><span className="wb-file"><FileCode2 size={19} aria-hidden="true" />{files.length === 1 ? files[0] : `${files.length} files`}</span><ChangeCode pairs={shownPairs} /></> : null;
  const baselinePairs = baseline ? reference?.pairs?.slice(0, 2) : undefined;
  return <section id="report-verdict" className={`wb${brief ? ' brief' : ''} ${baseline ? 'baseline' : kind}`} aria-label="Analysis decision">
    {toolbar && <div className="wb-toolbar">{toolbar}</div>}
    <div className="wb-answer">
      <div>
        {baseline ? <span className="decision baseline"><ShieldCheck size={16} aria-hidden="true" />BASELINE</span> : <Decision decision={report.decision} />}
        <h2>{title}</h2>
        {!brief && <p className="wb-caveat"><Info size={16} aria-hidden="true" /><span>{kind === 'safe' && !baseline && <span>No new blocking issues found.</span>} {kind === 'review' && incomplete ? `${brand.name} could not check this change completely. “No path found” does not mean safe here.` : <span>{caveat}</span>}</span></p>}
      </div>
      {!brief && <Score score={report.score} kind={kind} empty={report.nothing_to_analyze === true} />}
    </div>
    {places.length > 0 && <Places items={places} headline={report.headline} elsewhere={report.decision === 'SAFE TO MERGE'} />}
    {incomplete && !places.length && <p role="alert" className="wb-alert"><TriangleAlert size={18} aria-hidden="true" /><span>{kind === 'safe' && report.change_analysis_complete === true ? 'Nothing in your change needs a review. Parts that were already there were not checked. They are listed under coverage diagnostics.' : 'Analysis incomplete: there may be more paths than shown here. First look at the parts listed under coverage diagnostics.'}</span></p>}
    <div className="wb-change" role="group" aria-label="Responsible change">
      {code && cause >= 0 ? <button type="button" className={`wb-code${selection?.kind === 'link' && selection.index === cause ? ' selected' : ''}`} aria-expanded={selection?.kind === 'link' && selection.index === cause}
        onClick={event => select({ kind: 'link', index: cause }, event.currentTarget)}>{code}
        <span className="wb-inspect">Inspect link<ChevronRight size={16} aria-hidden="true" /></span></button>
        : <div className="wb-code">{code ?? (baselinePairs?.length
          ? <><span className="wb-file"><FileCode2 size={19} aria-hidden="true" />{baselinePairs[0]!.file}</span><span className="wb-diff">{baselinePairs.map(pair => <code key={pair.before}>{pair.before}</code>)}</span></>
          : <p>{baseline ? 'Before configuration — no After change yet.' : report.responsible_change || 'Review the modeled changes and relationship evidence below.'}</p>)}</div>}
      {pairs && pairs.length > shownPairs.length && <p className="wb-more">+{pairs.length - shownPairs.length} more changed {pairs.length - shownPairs.length === 1 ? 'line' : 'lines'} under “What changed”</p>}
      {action && <div className="wb-action">{action}</div>}
    </div>
    {exposures.length > 0 && <Exposures items={exposures} />}
    {exposures.length > 0 && !described ? <p className="wb-exposures-note">{incomplete
      ? 'No modeled attack path is needed for this result. The analysis is incomplete, so paths may be missing.'
      : 'No modeled attack path is needed for this result.'}</p>
    : <div className="wb-map" data-testid="attack-graph">
      <div className="wb-map-heading">
        <h3><Route size={20} aria-hidden="true" />Attack path</h3>
        {choices.length > MIN_PATHS_TO_FILTER && origins.length > 1 && <div className="segmented wb-filter" role="group" aria-label="Show paths">
          {(['all', ...origins] as const).map(item => <button type="button" key={item} aria-pressed={filter === item} onClick={() => { setFilter(item); setChoiceKey(''); setSelection(null); }}>
            {item === 'all' ? 'All' : ORIGIN[item]} {item === 'all' ? choices.length : choices.filter(entry => entry.origin === item).length}</button>)}
        </div>}
        {choices.length > 1 ? <label><span className="sr-only">Choose an attack path</span><select value={choice?.key} onChange={event => { setChoiceKey(event.target.value); setSelection(null); }}>
          {shownChoices.map((item, index) => <option key={item.key} value={item.key}>{`Path ${index + 1} of ${shownChoices.length} · ${ORIGIN[item.origin]} · to ${item.path.labels.at(-1) ?? 'resource'}`}</option>)}
        </select></label>
          : described && <span><MousePointerClick size={17} aria-hidden="true" />Select a step or link for details</span>}
      </div>
      {kind !== 'safe' && incomplete && <CoverageFlow chips={chips} />}
      {kind === 'review' && !incomplete && !hasNewPath && !exposures.length && <div className="wb-findings"><p>Needs a human decision</p>
        {raised.length ? <ul className="finding-chips">{raised.slice(0, 4).map((finding, index) => <li key={index}>{finding.label}</li>)}</ul> : <p className="muted">Review the evidence and coverage below.</p>}</div>}
      {described && choice ? <div className={`${changing ? 'changing' : ''}${described.steps.length > MAX_STEPS_IN_A_ROW ? ' wb-long' : ''}`}>
        {choice.origin === 'existing' && <p className="wb-map-note">This path already existed. This change did not add it.</p>}
        <PathMap key={choice.key} steps={described.steps} links={described.links} selected={selection} unreachable={unreachable} onSelect={select} />
        {!brief && <><PathLegend links={described.links} />
        <PathText key={`text-${choice.key}`} steps={described.steps} links={described.links} /></>}
      </div>
        : <div className="wb-clear">{incomplete || kind !== 'safe' ? <CircleHelp size={30} aria-hidden="true" /> : <ShieldCheck size={30} aria-hidden="true" />}<strong>No modeled attack path from the internet</strong><p>{incomplete ? 'The analysis is incomplete, so paths may be missing.' : 'Resources may have relationships without being internet-reachable.'}</p></div>}
      {kind === 'safe' && !baseline && existing > 0 && <p className="wb-map-note">{existing} existing modeled {existing === 1 ? 'path remains' : 'paths remain'} in the candidate.{choices.length > 1 && ' Choose one above to inspect it.'}</p>}
    </div>}
    {footer && <div className="wb-footer">{footer}</div>}
    {selection && described && <PathInspector steps={described.steps} links={described.links} selection={selection} docked={docked} unreachable={unreachable}
      advice={choice?.origin === 'new' ? matchedRecommendation(report) : undefined} action={action} onSelect={setSelection} onClose={close} />}
  </section>;
}
