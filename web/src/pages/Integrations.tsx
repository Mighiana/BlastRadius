import { useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, Circle } from 'lucide-react';
import { canManage, githubConfigSchema, githubHealthSchema, githubProjectSchema, installationsSchema, jobError, mutate, safeGitHubUrl, type Installation, type Organization, type Project } from '../api';
import { useAction, useResource } from '../hooks';
import { useOrganization } from '../session';
import { brand } from '../brand';
import { AuthGate } from '../components/AuthGate';
import { WorkspaceNav } from '../components/WorkspaceNav';
import { ProjectPicker, useProjectSelection } from '../components/ProjectPicker';
import { GitHubAccounts } from '../components/GitHubAccounts';
import { ReplayPanel } from '../components/ReplayPanel';
import { RepositoryPicker } from '../components/RepositoryPicker';
import { ErrorNotice, Loading, PageHeading } from '../components/UI';

const revokedHelp = 'GitHub reported that access to this repository ended. Restore access on GitHub, then connect again.';
const health: Record<string, { label: string; kind: 'ok' | 'warning' | 'error'; help: string }> = {
  healthy: { label: 'Healthy', kind: 'ok', help: 'GitHub confirms the App can read this repository and publish checks.' },
  installation_suspended: { label: 'App suspended', kind: 'error', help: 'The App installation is suspended on GitHub. A GitHub account admin must unsuspend it; pull requests are not checked until then.' },
  installation_removed: { label: 'App removed', kind: 'error', help: 'The App is no longer installed on this GitHub account. Install it again. Then choose “Connect GitHub” on this page, or, if that button is missing, ask the operator to verify the new installation.' },
  permissions_missing: { label: 'Permissions missing', kind: 'error', help: 'The installation lacks a required permission. A GitHub account admin must accept the permissions listed under “Required permissions”.' },
  repository_unavailable: { label: 'Repository not reachable', kind: 'error', help: 'The repository was deleted, transferred or removed from the App installation. Add it again on GitHub, or disconnect and choose another repository.' },
  rate_limited: { label: 'Not checked: GitHub rate limit', kind: 'warning', help: 'GitHub is limiting requests. The connection was not changed. Check again in a minute.' },
  github_unavailable: { label: 'Not checked: GitHub did not answer', kind: 'warning', help: 'The connection was not changed. Check again in a moment.' },
  github_not_configured: { label: 'GitHub not configured', kind: 'warning', help: 'The operator has not configured usable GitHub App credentials.' },
};

function Step({ done, title, children }: { done: boolean; title: string; children: React.ReactNode }) {
  return <li className={done ? 'done' : undefined}>{done ? <CheckCircle2 size={18} aria-hidden="true" /> : <Circle size={18} aria-hidden="true" />}
    <div><strong>{title}</strong> <span className="tag">{done ? 'Done' : 'To do'}</span><p>{children}</p></div></li>;
}

function ProjectConnection({ project, org, available, selfService, installations, installUrl, onConnected }: {
  project: Project; org: Organization; available: boolean; selfService: boolean; installations: Installation[]; installUrl: string | null; onConnected?: () => void;
}) {
  const url = `/api/projects/${encodeURIComponent(project.id)}/github`;
  const status = useResource(url, githubProjectSchema);
  const [confirm, setConfirm] = useState(false);
  const action = useAction();
  const connection = status.data?.connection;
  const run = status.data?.latest_run;
  const active = connection?.status === 'active';
  // Only a published result proves the whole path; a pending or failed run does not.
  const published = !!active && run?.status === 'published';
  const checked = useResource(active ? `${url}/health` : null, githubHealthSchema);
  const state = checked.data ? health[checked.data.state] ?? { label: checked.data.state, kind: 'warning' as const, help: '' } : null;
  const repositoryUrl = connection && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(connection.full_name) ? `https://github.com/${connection.full_name}` : null;
  const verified = installations.some(item => item.status === 'active');
  const manager = canManage(org.role);
  return <><section className="panel" aria-labelledby="setup-progress"><h2 id="setup-progress">Setup progress</h2>
    {published && checked.data?.state === 'healthy' ? <div className="notice ok" role="status"><CheckCircle2 size={18} aria-hidden="true" />Setup complete. Pull requests in {connection?.full_name} are being checked.</div> : null}
    {published && checked.data && checked.data.state !== 'healthy' ? <p className="notice warning" role="status">A first check was published, but the connection has a problem now. See “Health” below.</p> : null}
    <ol className="setup-steps">
      <Step done={verified} title={selfService ? 'Connect your GitHub account' : 'Install the GitHub App'}>{verified ? selfService ? 'A GitHub account is connected to this workspace.' : 'The App is installed and the operator has verified it for this workspace.' : selfService ? 'Install the App and connect GitHub above.' : available ? 'A GitHub account admin installs the App for the repositories to check. Then the operator verifies the installation for this workspace; installing alone does not connect it.' : 'Waiting for the operator to configure GitHub.'}
        {!verified && !selfService && installUrl && available && <> <a className="text-link" href={installUrl} target="_blank" rel="noreferrer">Open GitHub App installation</a></>}</Step>
      <Step done={!!active} title="Choose a repository">{active ? `${connection.full_name} is connected to this project.` : 'Pick the repository from the list below.'}</Step>
      <Step done={published} title="Run the first check">{published && run ? `Pull request #${run.pull_number} was checked.` : active && run ? `Pull request #${run.pull_number} was received, but no result is published yet. See “Latest retained PR run” below.` : `Open a pull request that changes a Terraform file. ${brand.name} adds a check and a comment within a few minutes. To block risky merges, mark the “${brand.name}” check as required in the branch protection of the repository.`}</Step>
    </ol></section>
  {active && !project.archived_at && <ReplayPanel key={project.id} projectId={project.id} role={org.role} />}
  <section className="panel"><div className="panel-heading"><h2>Project connection</h2><button className="button secondary" onClick={() => { status.reload(); checked.reload(); }}>Refresh connection</button></div>
    <ErrorNotice error={status.error} retry={status.reload} /><ErrorNotice error={action.error} />
    {status.loading && <Loading>Loading connection…</Loading>}{action.notice && <p role="status" className="notice ok">{action.notice}</p>}
    {status.data && <>{connection ? <p><strong>{connection.full_name}</strong> · <span className="tag">{connection.status}</span></p> : <p>No repository connected to this project.</p>}
      {connection?.status === 'revoked' && <p className="notice error">{revokedHelp}</p>}
      {active && <div className="connection-health" aria-live="polite"><ErrorNotice error={checked.error} retry={checked.reload} />{checked.loading && <Loading>Checking connection with GitHub…</Loading>}
        {state && <p className={`notice ${state.kind === 'ok' ? 'ok' : state.kind}`}><span><strong>Health: {state.label}.</strong> {state.help}</span></p>}</div>}
      {run ? <><h3>Latest retained PR run</h3><dl className="facts"><div><dt>PR</dt><dd>#{run.pull_number}</dd></div><div><dt>Publication state</dt><dd>{run.status}</dd></div><div><dt>Base</dt><dd><code>{run.base_ref} · {run.base_sha}</code></dd></div><div><dt>Head</dt><dd><code>{run.head_ref} · {run.head_sha}</code></dd></div></dl>
        {run.error && <p className="notice">{jobError(run.error)}</p>}
        <div className="button-row">{run.analysis_id && <Link className="button secondary" to={`/dashboard?project=${encodeURIComponent(project.id)}&analysis=${encodeURIComponent(run.analysis_id)}`}>Open analysis</Link>}
          {repositoryUrl && <a className="button secondary" href={`${repositoryUrl}/pull/${run.pull_number}`} target="_blank" rel="noreferrer">Open pull request</a>}
          {repositoryUrl && run.check_id && <a className="button secondary" href={`${repositoryUrl}/runs/${run.check_id}`} target="_blank" rel="noreferrer">Open check</a>}
        </div></> : <p className="muted">No retained PR runs. This does not verify webhook delivery or check publication.</p>}
      {manager && available && !project.archived_at && !active && <><h3>{connection ? 'Connect again' : 'Choose a repository'}</h3>
        <RepositoryPicker organizationId={org.id} projectId={project.id} installations={installations} busy={action.busy} onConnect={(installationId, repository) => {
          void action.run(async () => {
            await mutate(url, 'PUT', { installation_id: installationId, repository_id: repository.id }); status.reload(); onConnected?.();
          }, `${repository.full_name} is connected. Open a pull request that edits a .tf file to run your first check.`);
        }} /></>}
    </>}
    {manager && connection && connection.status !== 'disconnected' && (confirm ? <div className="notice confirm-delete"><span>Disconnect future PR analysis? Retained workspace reports remain available. This does not uninstall the GitHub App. You can connect this repository again afterwards. A different repository is possible only while this project has no pull request results; otherwise create a new project for it.</span><button className="button danger" disabled={action.busy} onClick={() => { void action.run(async () => { await mutate(url, 'DELETE'); setConfirm(false); status.reload(); }, 'Project disconnected.'); }}>Confirm disconnect</button><button className="button secondary" onClick={() => setConfirm(false)}>Cancel</button></div> : <button className="button secondary" onClick={() => setConfirm(true)}>Disconnect project</button>)}
    {!manager && <p className="notice">Only owners and admins can connect or disconnect projects.</p>}
    {project.archived_at && <p className="notice">Restore this project in settings before connecting it.</p>}
  </section></>;
}
function IntegrationContent() {
  const config = useResource('/api/github/config', githubConfigSchema);
  const { organization: org } = useOrganization();
  const [connectedCount, setConnectedCount] = useState(0);
  const installations = useResource(org ? `/api/organizations/${encodeURIComponent(org.id)}/github/installations` : null, installationsSchema);
  const selection = useProjectSelection(org);
  let installUrl: string | null = null;
  try { if (config.data?.installation_url) installUrl = safeGitHubUrl(config.data.installation_url); } catch { /* Invalid provider links are not rendered. */ }
  const selfService = config.data?.self_service ?? false;
  const permissions = config.data && <><h3>Required permissions</h3><ul className="findings">{Object.entries(config.data.permissions).map(([permission, value]) => <li key={permission}><code>{permission}</code>: {value}{permission === 'members' && ' (organizations only)'}</li>)}</ul>
    <p>The App reads bounded Terraform snapshots and can publish checks and PR comments. It does not execute contributor workflows, scripts or Terraform providers.</p></>;
  if (selfService && org) return <><WorkspaceNav /><div className="report-stack">
    <GitHubAccounts org={org} installUrl={installUrl} installations={installations.data?.installations ?? []} reload={installations.reload} connectedCount={connectedCount} />
    <ErrorNotice error={installations.error} retry={installations.reload} />
    <ProjectPicker selection={selection} />
    {selection.project && <ProjectConnection key={selection.project.id} org={org} project={selection.project} available selfService installations={installations.data?.installations ?? []} installUrl={installUrl} onConnected={() => setConnectedCount(n => n + 1)} />}
    <details className="panel"><summary>What the App may do</summary>{permissions}</details>
  </div></>;
  return <><WorkspaceNav /><div className="report-stack"><section className="panel"><h2>GitHub App setup</h2>
    <ErrorNotice error={config.error} retry={config.reload} />{config.loading && <Loading>Checking GitHub configuration…</Loading>}
    {config.data && <>{config.data.available
      ? <><p className="notice">Your server admin needs to register this workspace before the GitHub App can run checks.</p>
          <ol className="guide-steps"><li>Install the App on GitHub for the repositories you want to check.</li><li>Your server admin verifies the installation and links it to this workspace.</li><li>A workspace owner or admin picks the repository below and makes the {brand.name} check required in GitHub.</li></ol>
          {installUrl && <a className="button secondary" href={installUrl} target="_blank" rel="noreferrer">Open GitHub App installation</a>}</>
      : <><p className="notice">The GitHub App is not set up on this server yet. You can check pull requests today with GitHub Actions instead.</p>
          <div className="button-row"><Link className="button primary" to="/guide#actions">Set up GitHub Actions</Link></div></>}
      {permissions}
    </>}
  </section><section className="panel"><div className="panel-heading"><h2>Registered installations</h2><button className="button secondary" onClick={installations.reload}>Refresh installations</button></div><ErrorNotice error={installations.error} retry={installations.reload} />{installations.loading && <Loading>Loading installations…</Loading>}{installations.data?.installations.map(item => <p key={item.id}>{item.account_login} · <strong>{item.status}</strong> · verified {new Date(item.verified_at * 1000).toLocaleDateString()}</p>)}{installations.data?.installations.length === 0 && <p>No verified installations are registered to this workspace. Ask the deployment operator to complete registration.</p>}</section>
    <ProjectPicker selection={selection} />
    {org && selection.project && <ProjectConnection key={selection.project.id} org={org} project={selection.project} available={config.data?.available ?? false} selfService={false} installations={installations.data?.installations ?? []} installUrl={installUrl} />}
  </div></>;
}
export default function Integrations() {
  return <div className="container page"><PageHeading title="GitHub">Connect a repository to check its pull requests.</PageHeading><AuthGate><IntegrationContent /></AuthGate></div>;
}
