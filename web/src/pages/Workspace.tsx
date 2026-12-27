import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useLocation, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { ArrowRight, FolderPlus, RefreshCw, Trash2 } from 'lucide-react';
import { canAnalyze, canManage, historySchema, jobError, jobSchema, jobStatus, mutate, projectSchema, request, type Job, type Organization } from '../api';
import { useAction, useResource } from '../hooks';
import { planName } from '../plans';
import { useOrganization, useSession } from '../session';
import { AnalysisForm, FIRST_PROJECT } from '../components/AnalysisForm';
import { CheckComparison } from '../components/CheckComparison';
import { AnalysisFeedback } from '../components/AnalysisFeedback';
import { Approvals } from '../components/Approvals';
import { AuthGate } from '../components/AuthGate';
import { Decision, Empty, ErrorNotice, Loading, PageHeading } from '../components/UI';
import { ReportView } from '../components/ReportView';
import { WorkspaceNav } from '../components/WorkspaceNav';
import { ProjectPagination, useProjectSelection } from '../components/ProjectPicker';

const INTERRUPTED = ['server_restarted', 'service_lease_lost'];

function DeleteReport({ job, onDeleted }: { job: Job; onDeleted: (job: Job) => void }) {
  const [asked, setAsked] = useState(false);
  const [kept, setKept] = useState(false);   // the focus goes back to where it was
  const { busy, error, run } = useAction();
  if (!asked) return <p><button className="button secondary" autoFocus={kept} onClick={() => setAsked(true)}><Trash2 size={16} aria-hidden="true" />Delete this result</button></p>;
  return <><ErrorNotice error={error} /><div className="confirm-delete" role="group" aria-label="Delete this result"><span>Delete this result and its report for everyone in the workspace? It cannot be brought back. The check still counts.</span>
    <button className="button danger" disabled={busy} onClick={() => { void run(async () => { await mutate(`/api/analyses/${encodeURIComponent(job.id)}`, 'DELETE'); onDeleted(job); }); }}>Yes, delete it</button>
    <button className="button secondary" autoFocus disabled={busy} onClick={() => { setKept(true); setAsked(false); }}>Keep it</button></div></>;
}
/** How many of the checks sent from this page can start again by themselves. */
const KEPT_CHECKS = 5;
function JobView({ id, onComplete, sendAgain, onDeleted }: { id: string; onComplete: () => void; sendAgain: (id: string, signal: AbortSignal) => Promise<boolean>; onDeleted: (job: Job) => void }) {
  const { session } = useSession();
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [retry, setRetry] = useState(0);
  const resultRef = useRef<HTMLElement>(null);
  const status = job?.status;
  // Who went to a field after this check was opened already works on the next one: the page stays there.
  const chosen = useRef<EventTarget | null>(null);
  useEffect(() => {
    chosen.current = null;
    const follow = (event: FocusEvent) => { chosen.current = event.target; };
    document.addEventListener('focusin', follow);
    return () => { document.removeEventListener('focusin', follow); };
  }, [id]);
  useEffect(() => {
    const active = document.activeElement;
    if (!status || active && active === chosen.current && active.matches('input, textarea, select')) return;
    resultRef.current?.focus({ preventScroll: true });
    resultRef.current?.scrollIntoView({ block: 'start' });
  }, [status]);
  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    let delay = 1000;
    setJob(null); setError(null);
    async function poll() {
      try {
        const next = await request(`/api/analyses/${encodeURIComponent(id)}`, jobSchema, { signal: controller.signal });
        if (controller.signal.aborted) return;
        if (next.status === 'failed' && INTERRUPTED.includes(next.error ?? '') && await sendAgain(id, controller.signal)) return;
        if (controller.signal.aborted) return;
        setJob(next);
        if (next.status === 'queued' || next.status === 'running') {
          timer = setTimeout(() => { void poll(); }, delay);
          delay = Math.min(delay * 1.5, 5000);
        } else onComplete();
      } catch (err) {
        if (!controller.signal.aborted) {
          setJob(null);
          setError(err instanceof Error ? err : new Error('Could not read this analysis.'));
          onComplete();
        }
      }
    }
    void poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [id, retry, onComplete, sendAgain]);
  return <section ref={resultRef} tabIndex={-1} aria-label="Selected analysis" className="selected-analysis">
    <ErrorNotice error={error} retry={() => setRetry(n => n + 1)} />
    {!job && !error && <Loading>Opening analysis…</Loading>}
    {job && <><div className="analysis-heading"><h2>Analysis result</h2><span className="tag">{jobStatus[job.status]}</span></div>
      {(job.status === 'queued' || job.status === 'running') && <Loading>{job.status === 'queued' ? 'Queued — waiting for an available worker…' : 'Analyzing Terraform in an isolated worker…'}</Loading>}
      {job.status === 'failed' && <ErrorNotice error={new Error(jobError(job.error, job.error_location))} />}
      {job.status === 'succeeded' && job.result && <ReportView report={job.result} jobId={id} />}
      {job.status === 'succeeded' && job.result && <Approvals key={`approvals-${job.id}`} job={job} />}
      {job.status === 'succeeded' && job.result && <CheckComparison key={`compare-${job.id}`} job={job} />}
      {(job.status === 'succeeded' || job.status === 'failed') && <AnalysisFeedback key={job.id} analysisId={job.id} />}
      <div className="analysis-heading"><h3>{job.base_label} <ArrowRight size={20} aria-hidden="true" /> {job.candidate_label}</h3></div>
      <details className="panel"><summary>Analysis provenance & trusted policy</summary><dl className="facts"><div><dt>Input</dt><dd>{job.input_type ?? 'Not recorded'}</dd></div><div><dt>Before ref / SHA</dt><dd><code>{job.base_ref ?? 'Not recorded'} / {job.base_sha ?? 'Not recorded'}</code></dd></div><div><dt>After ref / SHA</dt><dd><code>{job.candidate_ref ?? 'Not recorded'} / {job.candidate_sha ?? 'Not recorded'}</code></dd></div></dl>{job.policy_snapshot ? <pre><code>{JSON.stringify(job.policy_snapshot, null, 2)}</code></pre> : <p>No policy snapshot was recorded for this analysis.</p>}</details>
      {(job.status === 'succeeded' || job.status === 'failed') && canAnalyze(session?.organizations.find(item => item.id === job.organization_id)?.role) && <DeleteReport job={job} onDeleted={onDeleted} />}
    </>}
  </section>;
}

function WorkspaceContent() {
  const { session, refresh } = useSession();
  const location = useLocation();
  const historyOnly = location.pathname === '/history';
  const [params, setParams] = useSearchParams();
  const { organization: org, selectOrganization: setOrgId } = useOrganization();
  const analysisId = params.get('analysis') ?? '';
  const selection = useProjectSelection(org);
  const { projects, linkedProject, project } = selection;
  useEffect(() => {
    if (!params.has('organization') && linkedProject.data && session?.organizations.some(item => item.id === linkedProject.data?.organization_id)) setOrgId(linkedProject.data.organization_id);
  }, [linkedProject.data, params, session, setOrgId]);
  const [historyLimit, setHistoryLimit] = useState(50);
  const [historyPage, setHistoryPage] = useState(0);
  const [filters, setFilters] = useState({ status: '', decision: '', input_type: '', branch: '', since: '', until: '' });
  const [appliedFilters, setAppliedFilters] = useState('');
  const history = useResource(project ? `/api/projects/${encodeURIComponent(project.id)}/analyses?limit=${historyLimit}&offset=${historyPage * historyLimit}${appliedFilters}` : null, historySchema);
  const reloadHistory = history.reload;
  const [projectName, setProjectName] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const [confirmDelete, setConfirmDelete] = useState('');
  const canWrite = canAnalyze(org?.role);
  // Someone who may create projects can check right away: the first check creates the project.
  // The form stays the same one while that project appears, so that its files are not lost.
  const firstRun = !!org && canManage(org.role) && !selection.page && !params.get('project') && projects.data?.projects.length === 0;
  const [form, setForm] = useState({ org: '', project: '', key: '' });
  const orgId = org?.id ?? '', selected = params.get('project');
  let current = { org: '', project: '', key: '' };
  if (firstRun) current = { org: orgId, project: '', key: 'first' };
  else if (project?.archived_at) current = { org: '', project: '', key: '' };
  else if (project && org) current = form.org === orgId && (form.project === project.id || (form.key === 'first' && !form.project))
    ? { ...form, project: project.id } : { org: orgId, project: project.id, key: project.id };
  else if (org && form.org === orgId && (!projects.data || linkedProject.loading) && (!selected || !form.project || selected === form.project)) current = form;
  const { org: formOrg, project: formProject, key: formKey } = current;
  useEffect(() => { setForm({ org: formOrg, project: formProject, key: formKey }); }, [formOrg, formProject, formKey]);
  const showForm = !historyOnly && canWrite && !!formKey;
  // Both ways to make a project use this, so that a quick second click never makes another one.
  const making = useRef<{ org: string; id: Promise<string>; done: boolean } | null>(null);
  const [makingProject, setMakingProject] = useState(false);
  useEffect(() => { if (firstRun && making.current?.done) making.current = null; }, [firstRun, orgId]);
  const [deletedIn, setDeletedIn] = useState('');
  useEffect(() => { setDeletedIn(''); }, [orgId]);
  useEffect(() => { setHistoryPage(0); setConfirmDelete(''); }, [org?.id]);
  const workspaceLimitReached = (session?.organizations.filter(item => item.role === 'owner').length ?? 0) >= 5;
  const complete = useCallback(() => { reloadHistory(); void refresh(); }, [reloadHistory, refresh]);
  function selectProject(id: string) {
    setParams({ organization: org?.id ?? '', project: id }); setHistoryPage(0); setConfirmDelete(''); setNotice(''); setDeletedIn('');
  }
  function makeProject(organizationId: string, name: string) {
    const id = request('/api/projects', projectSchema, { method: 'POST', body: JSON.stringify({ organization_id: organizationId, name }) }).then(created => created.id);
    const entry = { org: organizationId, id, done: false };
    making.current = entry;
    setMakingProject(true);
    id.then(() => { entry.done = true; projects.reload(); void refresh(); }, () => { if (making.current === entry) making.current = null; }).finally(() => setMakingProject(false));
    return id;
  }
  async function createFirstProject() {
    if (!org) throw new Error('Choose a workspace first.');
    return making.current?.org === org.id ? making.current.id : makeProject(org.id, FIRST_PROJECT);
  }
  function deleted(job: Job) {
    // Someone who has gone on to another workspace or result stays there.
    if (opened.current !== `${job.organization_id} ${job.id}`) return;
    setParams({ organization: job.organization_id, project: job.project_id }); setNotice(''); setDeletedIn(job.organization_id); history.reload();
  }
  async function createProject(event: FormEvent) {
    event.preventDefault();
    if (!org || busy || makingProject) return;
    setError(null);
    try {
      const id = await makeProject(org.id, projectName.trim());
      setProjectName(''); selectProject(id);
    } catch (err) { setError(err instanceof Error ? err : new Error('Could not create project.')); }
  }
  async function createOrganization(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(null);
    try {
      const created = await request('/api/organizations', z.object({ id: z.string(), name: z.string() }), { method: 'POST', body: JSON.stringify({ name: organizationName.trim() }) });
      setOrganizationName(''); await refresh();
      setOrgId(created.id); setParams({ organization: created.id }); setHistoryPage(0); setConfirmDelete('');
      setNotice(`Workspace “${created.name}” created. You can check your first change now.`);
    } catch (err) { setError(err instanceof Error ? err : new Error('Could not create workspace.')); }
    finally { setBusy(false); }
  }
  const opened = useRef('');
  opened.current = `${orgId} ${analysisId}`;
  async function deleteAnalysis(id: string) {
    setBusy(true); setError(null);
    try {
      await mutate(`/api/analyses/${encodeURIComponent(id)}`, 'DELETE');
      if (project && opened.current === `${project.organization_id} ${id}`) setParams({ organization: project.organization_id, project: project.id });
      setConfirmDelete(''); history.reload();
    } catch (err) { setError(err instanceof Error ? err : new Error('Could not delete analysis.')); }
    finally { setBusy(false); }
  }
  // The files of the last checks, only in this page, so that a check that an update stopped can start again by itself.
  const sent = useRef(new Map<string, string>());
  function submitted(job: Job, body: string, again = false) {
    if (!again) sent.current.set(job.id, body);   // each check starts again only once
    setDeletedIn('');
    for (const id of [...sent.current.keys()].slice(0, -KEPT_CHECKS)) sent.current.delete(id);
    setNotice(again ? 'The service was updated during your check, so we started the check again. It counts once.' : '');
    setParams({ organization: job.organization_id, project: job.project_id, analysis: job.id }); history.reload(); void refresh();
  }
  const latest = useRef(submitted);
  latest.current = submitted;
  const sendAgain = useCallback(async (id: string, signal: AbortSignal) => {
    const body = sent.current.get(id);
    if (!body) return false;
    sent.current.delete(id);
    try {
      const job = await request('/api/analyses', jobSchema, { method: 'POST', body, signal });
      if (!signal.aborted) latest.current(job, body, true);   // else the person looks at something else now
      return true;
    } catch { return false; }
  }, []);
  return <>
    <WorkspaceNav />
        {notice && <p role="status" className="notice">{notice}</p>}
    {!!deletedIn && deletedIn === orgId && <p role="status" className="notice">The result was deleted.</p>}
    <ErrorNotice error={error} />
    <ErrorNotice error={linkedProject.error} retry={linkedProject.reload} />
    {analysisId && <><JobView key={analysisId} id={analysisId} onComplete={complete} sendAgain={sendAgain} onDeleted={deleted} /><p className="analysis-back"><a className="button secondary" href="#analysis-inputs">{historyOnly ? 'Browse analysis history' : canWrite ? 'Edit inputs or run another analysis' : 'Browse projects and history'}<ArrowRight size={16} aria-hidden="true" /></a></p></>}
    <div className={`workspace-layout${firstRun && !historyOnly ? ' first-run' : ''}`} id="analysis-inputs"><aside className="project-sidebar panel">
      <div className="panel-heading"><h2>Projects</h2><button className="icon-button" aria-label="Refresh projects" onClick={projects.reload}><RefreshCw size={16} aria-hidden="true" /></button></div>
      {projects.loading && <Loading>Loading projects…</Loading>}
      <ErrorNotice error={projects.error} retry={projects.reload} />
      <div className="project-list">{selection.choices.map(item => <button key={item.id} aria-pressed={item.id === project?.id} onClick={() => selectProject(item.id)}>{item.name}{item.archived_at ? ' · archived' : ''}<ArrowRight size={15} aria-hidden="true" /></button>)}</div>
      {projects.data?.projects.length === 0 && <p>{selection.page ? 'No projects on this page. Go back to the previous page.' : canManage(org?.role) ? 'No projects yet. Your first check creates one, or name one here.' : 'No projects yet. An owner or admin can create one.'}</p>}
      <ProjectPagination selection={selection} />
      {canManage(org?.role) && org && <form className="project-form" onSubmit={event => { void createProject(event); }}><label>Project name<input placeholder="e.g. payments-production" required maxLength={100} value={projectName} onChange={event => setProjectName(event.target.value)} /></label><button className="button secondary" disabled={busy || makingProject || org.usage.projects >= org.usage.limits.projects}><FolderPlus size={16} aria-hidden="true" />Create project</button>{org.usage.projects >= org.usage.limits.projects && <p className="notice">Your {planName(org.plan)} plan allows {org.usage.limits.projects} {org.usage.limits.projects === 1 ? 'project' : 'projects'}. Archive a project or <Link to="/beta">request early access</Link> for more.</p>}</form>}
      {org && <div className="workspace-usage"><p><strong>{org.usage.analyses} / {org.usage.limits.analyses_per_month}</strong> changes this month</p><progress max={org.usage.limits.analyses_per_month} value={org.usage.analyses} aria-label="Changes used this month" /><small>{planName(org.plan)} plan · results kept {org.usage.limits.retention_days} days</small><Link to={`/billing?organization=${encodeURIComponent(org.id)}`}>View usage<ArrowRight size={14} aria-hidden="true" /></Link></div>}
      <details className="workspace-create" open={!org}><summary>{org ? 'Create another workspace' : 'Create a workspace'}</summary>{workspaceLimitReached ? <p className="muted">You already own the maximum of five workspaces. Select an existing workspace above.</p> : <form className="inline-form" onSubmit={event => { void createOrganization(event); }}><label>Workspace name<input required maxLength={100} value={organizationName} onChange={e => setOrganizationName(e.target.value)} /></label><button className="button secondary" disabled={busy || makingProject}>Create workspace</button></form>}</details>
    </aside>
      <div className="workspace-main">
        {!org && !projects.loading && <Empty title="No workspace yet"><p>Create a workspace to add projects and check your Terraform. No AWS keys needed, and none of your code is run.</p><Link className="text-link" to="/demo">Try an example in the public demo<ArrowRight size={16} aria-hidden="true" /></Link></Empty>}
        {org && !project && !projects.loading && !showForm && <Empty title="Your first comparison starts here"><p>{canManage(org.role) ? 'Choose “Check a change” and add your Terraform. The result is then shown here.' : canWrite ? 'An owner or admin creates the first project. Then you can add your Terraform here.' : 'An owner or admin creates the first project. Its results will be shown here.'} No AWS keys needed, and none of your code is run.</p><Link className="text-link" to="/demo">Try an example in the public demo<ArrowRight size={16} aria-hidden="true" /></Link></Empty>}
        {project && <>
          {project.archived_at && <p className="notice">This project is archived. Retained history remains available. An owner or admin can restore it in settings.</p>}
        </>}
        {showForm && <AnalysisForm key={`${orgId}-${formKey}`} projectId={project?.id} waiting={!project && !firstRun} createProject={createFirstProject} onSubmitted={submitted} />}
        {project && <>
          {!canWrite && <div className="notice">Viewer access: you can read and export analyses. Ask a workspace owner for write access.</div>}
          <section className="panel history-panel"><div className="panel-heading"><div><p className="eyebrow">{project.name}</p><h2>Analysis history</h2></div><button className="button secondary" onClick={history.reload}><RefreshCw size={15} aria-hidden="true" />Refresh</button></div>
            <details className="history-filter-box" open={historyOnly}><summary>Filter results</summary><form className="history-filters" onSubmit={e => {
              e.preventDefault();
              const query = new URLSearchParams();
              for (const [key, value] of Object.entries(filters)) {
                if (!value) continue;
                query.set(key, key === 'since' || key === 'until' ? String(new Date(value).getTime() / 1000) : value.trim());
              }
              setAppliedFilters(query.size ? `&${query}` : ''); setHistoryPage(0);
            }}><div className="form-grid">
              <label>Status<select value={filters.status} onChange={e => setFilters({ ...filters, status: e.target.value })}><option value="">All statuses</option>{Object.entries(jobStatus).map(([value, name]) => <option key={value} value={value}>{name}</option>)}</select></label>
              <label>Decision<select value={filters.decision} onChange={e => setFilters({ ...filters, decision: e.target.value })}><option value="">All decisions</option>{['SAFE TO MERGE', 'REVIEW REQUIRED', 'BLOCK CHANGE'].map(value => <option key={value} value={value}>{value}</option>)}</select></label>
              <label>Input type<select value={filters.input_type} onChange={e => setFilters({ ...filters, input_type: e.target.value })}><option value="">All inputs</option><option value="hcl">Uploaded HCL</option><option value="plan">Plan JSON</option><option value="github">GitHub pull request</option></select></label>
              <label>After branch<input maxLength={120} value={filters.branch} onChange={e => setFilters({ ...filters, branch: e.target.value })} /></label>
              <label>Since (local time)<input type="datetime-local" value={filters.since} onChange={e => setFilters({ ...filters, since: e.target.value })} /></label>
              <label>Until (local time)<input type="datetime-local" min={filters.since || undefined} value={filters.until} onChange={e => setFilters({ ...filters, until: e.target.value })} /></label>
            </div><div className="button-row"><button className="button secondary">Apply filters</button><button className="button secondary" type="button" onClick={() => { setFilters({ status: '', decision: '', input_type: '', branch: '', since: '', until: '' }); setAppliedFilters(''); setHistoryPage(0); }}>Clear filters</button></div></form></details>
            <ErrorNotice error={history.error} retry={history.reload} />
            {history.loading && <Loading>Loading history…</Loading>}
            {!history.loading && !history.data?.analyses.length && !history.error && <p className="muted">{appliedFilters ? 'No analyses match these filters on this page.' : 'No analyses on this page. Upload Terraform to run your first comparison.'}</p>}
            <div className="history-list">{history.data?.analyses.map(job => <article key={job.id} className={job.id === analysisId ? 'selected' : ''}>
              <button className="history-open" onClick={() => setParams({ organization: project.organization_id, project: project.id, analysis: job.id })}><span><strong>{job.base_label} → {job.candidate_label}</strong><small>{new Date(job.created_at * 1000).toLocaleString()} · {job.input_type ?? 'input not recorded'}{job.candidate_ref && ` · ${job.candidate_ref}`}</small></span>
                {job.summary ? <Decision decision={job.summary.decision} /> : <span className="tag">{jobStatus[job.status]}</span>}</button>
              {canWrite && (confirmDelete === job.id ? <div className="confirm-delete"><span>Delete this analysis and report? Usage is not refunded.</span><button className="button danger" disabled={busy} onClick={() => { void deleteAnalysis(job.id); }}>Confirm delete</button><button className="button secondary" onClick={() => setConfirmDelete('')}>Cancel</button></div>
                : <button className="icon-button" disabled={busy} aria-label={`Delete analysis ${job.base_label} to ${job.candidate_label}`} onClick={() => setConfirmDelete(job.id)}><Trash2 size={16} aria-hidden="true" /></button>)}
            </article>)}</div>
            <div className="pagination"><button className="button secondary" disabled={!historyPage || history.loading} onClick={() => setHistoryPage(n => n - 1)}>Previous</button><span>Page {historyPage + 1} · {history.data?.total ?? 0} results</span><button className="button secondary" disabled={history.loading || !history.data || history.data.offset + history.data.limit >= history.data.total} onClick={() => setHistoryPage(n => n + 1)}>Next</button><label className="sr-only" htmlFor="history-count">Analyses per page</label><select id="history-count" value={historyLimit} onChange={e => { setHistoryLimit(Number(e.target.value)); setHistoryPage(0); }}><option value={20}>20 / page</option><option value={50}>50 / page</option></select></div>
          </section>
        </>}
      </div>
    </div>
  </>;
}
export function UsageSummary({ organization }: { organization: Organization }) {
  return <div className="usage-meter"><div><strong>{organization.usage.analyses} / {organization.usage.limits.analyses_per_month}</strong><span>changes this month</span></div><progress max={organization.usage.limits.analyses_per_month} value={organization.usage.analyses} aria-label="Changes used this month" /><small>A pull request counts once a month, an upload each time.</small></div>;
}
export default function Workspace() {
  const { pathname } = useLocation();
  return <div className="container page"><PageHeading title={pathname === '/history' ? 'Past checks' : 'Check a change'}>{pathname === '/history' ? 'Every saved result for this project.' : 'Add the Terraform you have now and the version you want. See what opens.'}</PageHeading><AuthGate><WorkspaceContent /></AuthGate></div>;
}
