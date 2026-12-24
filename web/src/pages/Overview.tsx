import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Check as CheckIcon, Circle, CircleX, LoaderCircle, Plus, RefreshCw, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { canAnalyze, canManage, jobStatus, type Organization } from '../api';
import { overviewSchema, type Check, type OverviewData } from '../overview-api';
import { useResource } from '../hooks';
import { useOrganization } from '../session';
import { AuthGate } from '../components/AuthGate';
import { Decision, ErrorNotice, Loading, PageHeading } from '../components/UI';
import { WorkspaceNav } from '../components/WorkspaceNav';

const plural = (count: number, one: string, many = `${one}s`) => `${count.toLocaleString()} ${count === 1 ? one : many}`;
const when = (seconds: number) => new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

const OUTCOMES = [
  { key: 'blocked', label: 'Blocked', icon: ShieldAlert },
  { key: 'review', label: 'Needs review', icon: ShieldQuestion },
  { key: 'safe', label: 'Safe to merge', icon: ShieldCheck },
  { key: 'failed', label: 'Could not be checked', icon: CircleX },
  { key: 'running', label: 'Still running', icon: LoaderCircle },
] as const;

function link(path: string, org: Organization, extra: Record<string, string> = {}) {
  return `${path}?${new URLSearchParams({ organization: org.id, ...extra })}`;
}
function Result({ check }: { check: Check }) {
  return check.decision ? <Decision decision={check.decision} /> : <span className="tag">{jobStatus[check.status]}</span>;
}
function CheckLink({ check, org }: { check: Check; org: Organization }) {
  return <Link to={link('/history', org, { project: check.project_id, analysis: check.id })}>{check.base_label} → {check.candidate_label}</Link>;
}

function headline({ totals, days }: OverviewData) {
  const period = `in the last ${plural(days, 'day')}`;
  if (!totals.checks) return `No checks ${period}`;
  const open = [
    totals.blocked && `${totals.blocked} blocked`, totals.review && `${totals.review} to review`,
  ].filter(Boolean).join(', ');
  return `${plural(totals.checks, 'check')} ${period}${open ? `: ${open}` : ''}`;
}

function Results({ data }: { data: OverviewData }) {
  const { totals } = data;
  const shown = OUTCOMES.filter(({ key }) => totals[key] || key === 'blocked' || key === 'review' || key === 'safe');
  return <section className="panel overview-results" aria-labelledby="overview-results">
    <h2 id="overview-results">{headline(data)}</h2>
    {totals.checks > 0 && <div className="outcome-bar" aria-hidden="true">{shown.filter(({ key }) => totals[key]).map(({ key, label }) =>
      <span key={key} data-outcome={key} style={{ flexGrow: totals[key] }} title={`${label}: ${totals[key]} of ${totals.checks}`} />)}</div>}
    <dl className="outcome-counts">{shown.map(({ key, label, icon: Icon }) => <div key={key} data-outcome={key}>
      <dt><Icon size={17} aria-hidden="true" />{label}</dt><dd>{totals[key].toLocaleString()}</dd></div>)}</dl>
    {totals.checks > 0 && <ul className="overview-facts">
      <li><strong>{totals.paths_added.toLocaleString()}</strong> new critical {totals.paths_added === 1 ? 'path' : 'paths'} found by these checks</li>
      <li><strong>{totals.paths_removed.toLocaleString()}</strong> critical {totals.paths_removed === 1 ? 'path' : 'paths'} removed by the checked changes</li>
      <li><strong>{totals.verified_fixes.toLocaleString()}</strong> {totals.verified_fixes === 1 ? 'check comes' : 'checks come'} with a fix that was analyzed again and is safe to merge</li>
    </ul>}
  </section>;
}

function FirstSteps({ data, org }: { data: OverviewData; org: Organization }) {
  const connected = data.projects.some(project => project.repository);
  const steps = [
    { done: data.project_total > 0, title: 'Create a project', text: 'One project for each Terraform folder you want to check.', to: link('/dashboard', org), action: 'Create a project', show: canManage(org.role) },
    { done: false, title: 'Check your first change', text: 'Add the files you have now and the files you want.', to: link('/dashboard', org), action: 'Check a change', show: canAnalyze(org.role) && data.project_total > 0 },
    { done: connected, title: 'Connect GitHub (optional)', text: 'Pull requests are then checked without uploads.', to: link('/integrations', org), action: 'Open GitHub settings', show: canManage(org.role) && data.project_total > 0 },
  ];
  return <section className="panel" aria-labelledby="first-steps"><h2 id="first-steps">Get to your first result</h2>
    <ol className="first-steps">{steps.map(step => <li key={step.title} data-done={step.done}>
      {step.done ? <CheckIcon size={20} aria-hidden="true" /> : <Circle size={20} aria-hidden="true" />}
      <div><strong>{step.title}</strong>{step.done && <span className="sr-only"> (done)</span>}<p>{step.text}</p></div>
      {!step.done && step.show && <Link className="button secondary" to={step.to}>{step.action}</Link>}
    </li>)}</ol>
    <p className="muted">Want to see a result first? <Link to="/demo">Open the public demo</Link>.</p>
  </section>;
}

function Projects({ data, org }: { data: OverviewData; org: Organization }) {
  const [query, setQuery] = useState('');
  const needle = query.trim().toLowerCase();
  const rows = data.projects.filter(row => `${row.name} ${row.repository ?? ''}`.toLowerCase().includes(needle));
  return <section className="panel" aria-labelledby="overview-projects">
    <div className="panel-heading"><h2 id="overview-projects">Projects</h2>
      {data.projects.length > 5 && <label className="overview-search"><span className="sr-only">Find a project</span><input type="search" placeholder="Find a project" value={query} onChange={event => setQuery(event.target.value)} /></label>}</div>
    {rows.length ? <div className="table-scroll"><table className="overview-table"><thead><tr><th scope="col">Project</th><th scope="col">Newest check</th><th scope="col">Result</th><th scope="col" className="number">Checks</th></tr></thead>
      <tbody>{rows.map(row => <tr key={row.id}>
        <th scope="row"><Link to={link('/history', org, { project: row.id })}>{row.name}</Link>{row.archived && <span className="tag">Archived</span>}{row.repository && <small>{row.repository}</small>}</th>
        <td data-label="Newest check">{row.latest ? <><CheckLink check={row.latest} org={org} /><small>{when(row.latest.created_at)}</small></> : <span className="muted">No check in this period</span>}</td>
        <td data-label="Result">{row.latest ? <Result check={row.latest} /> : <span className="muted">None</span>}</td>
        <td data-label="Checks" className="number">{row.checks.toLocaleString()}</td>
      </tr>)}</tbody></table></div> : <p className="muted">No project matches “{query}”.</p>}
    {data.project_total > data.projects.length && <p className="muted">The {data.projects.length} most recently used projects of {data.project_total}. Find the others under History.</p>}
  </section>;
}

function Recent({ data, org }: { data: OverviewData; org: Organization }) {
  const names = new Map(data.projects.map(project => [project.id, project.name]));
  return <section className="panel" aria-labelledby="overview-recent"><h2 id="overview-recent">Latest checks</h2>
    <ol className="overview-recent">{data.recent.map(check => <li key={check.id}>
      <div><CheckLink check={check} org={org} /><small>{[names.get(check.project_id), check.candidate_ref, when(check.created_at)].filter(Boolean).join(', ')}</small></div>
      <Result check={check} /></li>)}</ol>
  </section>;
}

function Quota({ org }: { org: Organization }) {
  const { analyses, limits, projects } = org.usage;
  const left = Math.max(0, limits.analyses_per_month - analyses);
  return <section className="panel" aria-labelledby="overview-quota"><h2 id="overview-quota">Usage this month</h2>
    <p><strong>{plural(left, 'check')} left</strong> of {limits.analyses_per_month.toLocaleString()}</p>
    <progress max={limits.analyses_per_month} value={analyses} aria-label="Checks used this month" />
    <p className="muted">{projects} of {plural(limits.projects, 'project')} used. Results are kept for {plural(limits.retention_days, 'day')}.</p>
    <Link className="text-link" to={link('/billing', org)}>See usage and plans</Link>
  </section>;
}

function OverviewContent() {
  const { organization: org } = useOrganization();
  const [days, setDays] = useState(30);
  const overview = useResource(org ? `/api/organizations/${encodeURIComponent(org.id)}/overview?days=${days}` : null, overviewSchema);
  const data = overview.data;
  const retention = org?.usage.limits.retention_days ?? 0;
  const periods = [7, 30, 90].filter((_, index, all) => index === 0 || (all[index - 1] ?? 0) < retention);
  return <><WorkspaceNav />
    {org && <>
      <div className="overview-toolbar">
        {periods.length > 1 ? <label>Period<select value={days} onChange={event => setDays(Number(event.target.value))}>{periods.map(period =>
          <option key={period} value={period}>Last {Math.min(period, retention)} days</option>)}</select></label> : <p className="muted">Your plan keeps results for {plural(retention, 'day')}.</p>}
        <div className="button-row">
          <button className="button secondary" onClick={overview.reload}><RefreshCw size={15} aria-hidden="true" />Refresh</button>
          {canAnalyze(org.role) && <Link className="button primary" to={link('/dashboard', org)}><Plus size={16} aria-hidden="true" />Check a change</Link>}
        </div>
      </div>
      <ErrorNotice error={overview.error} retry={overview.reload} />
      {overview.loading && <Loading>Loading the overview…</Loading>}
      {data && <div className="overview-grid">
        <div className="overview-main">
          {data.totals.checks ? <Results data={data} /> : <FirstSteps data={data} org={org} />}
          {data.projects.length > 0 && <Projects data={data} org={org} />}
        </div>
        <div className="overview-side"><Quota org={org} />{data.recent.length > 0 && <Recent data={data} org={org} />}</div>
      </div>}
    </>}
  </>;
}
export default function Overview() {
  return <div className="container page"><PageHeading title="Overview">What was checked, and what still needs a decision.</PageHeading><AuthGate><OverviewContent /></AuthGate></div>;
}
