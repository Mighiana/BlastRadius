import { useSearchParams } from 'react-router-dom';
import { canManage, githubChoicesSchema, githubStartSchema, mutate, request, safeGitHubUrl, type Installation, type Organization } from '../api';
import { useAction, useResource } from '../hooks';
import { brand } from '../brand';
import { ErrorNotice, Loading } from './UI';

const results: Record<string, string> = {
  cancelled: 'You cancelled on GitHub. Nothing was connected.',
  expired: 'This sign-in took too long or was opened in another browser. Start again.',
  failed: 'GitHub did not confirm your sign-in. Nothing was connected. Start again.',
  unavailable: 'GitHub did not answer. Nothing was connected. Try again in a moment.',
  limited: 'Too many attempts from this workspace. Try again in an hour.',
  disabled: 'Connecting GitHub yourself is switched off here.',
};
const states = {
  connected: 'Connected', other_workspace: 'Used by another workspace',
  suspended: 'Suspended on GitHub', permissions_missing: 'Accept the new permissions on GitHub first',
};

/** The GitHub accounts of a workspace, and the steps to add one without the operator. */
export function GitHubAccounts({ org, installUrl, installations, reload, connectedCount = 0, go = url => window.location.assign(url) }: {
  org: Organization; installUrl: string | null; installations: Installation[]; reload: () => void; connectedCount?: number; go?: (url: string) => void;
}) {
  const [params, setParams] = useSearchParams();
  const result = params.get('github');
  const base = `/api/organizations/${encodeURIComponent(org.id)}/github/connect`;
  const manager = canManage(org.role);
  const found = useResource(manager && result === 'choose' ? base : null, githubChoicesSchema);
  const action = useAction();
  const start = () => void action.run(async () => {
    const { authorize_url } = await request(`${base}/start`, githubStartSchema, { method: 'POST' });
    go(safeGitHubUrl(authorize_url));
  });
  const choose = (installationId: number, login: string) => void action.run(async () => {
    await mutate(base, 'POST', { installation_id: installationId }); found.reload(); reload();
  }, `${login} is connected. Now choose a repository below.`);
  const active = installations.filter(item => item.status === 'active');
  // A connected account is already in the list above.
  const choices = (found.data?.accounts ?? []).filter(item => !active.some(known => known.id === item.installation_id));
  // With an account connected, the next step is a repository, so this button steps back.
  const signIn = <button className={active.length ? 'button secondary' : 'button primary'} disabled={action.busy} onClick={start}>Connect GitHub</button>;
  const install = installUrl && <a className="button secondary" href={installUrl} target="_blank" rel="noreferrer">Install the App on GitHub</a>;
  const steps = <><ol className="guide-steps"><li>Install the App on GitHub and choose the repositories to check.</li><li>Come back here and connect GitHub. GitHub confirms that you administer the account.</li></ol>
    <p className="muted">{brand.name} uses your GitHub sign-in once and does not store it.</p>
    <div className="button-row">{install}{signIn}</div></>;
  return <section className="panel" aria-labelledby="github-accounts"><h2 id="github-accounts">GitHub account</h2>
    {active.length > 0 && <ul className="account-list">{active.map(item => <li key={item.id}><strong>{item.account_login}</strong> <span className="tag">Connected</span></li>)}</ul>}
    {result && results[result] && <p className="notice warning" role="status">{results[result]}</p>}
    <ErrorNotice error={action.error} />{action.notice && !connectedCount && <p role="status" className="notice ok">{action.notice}</p>}
    {!manager ? <p className="notice">Only owners and admins of this workspace can connect a GitHub account.</p>
      : result === 'choose' ? <><ErrorNotice error={found.error} retry={found.reload} />{found.loading && <Loading>Reading your GitHub accounts…</Loading>}
        {found.data && !found.data.verified && <><p className="notice warning" role="status">{results.expired}</p>{signIn}</>}
        {found.data?.verified && <>
          {found.data.accounts.length > 0 ? choices.length === 0 ? <p>Every account you administer here is already connected.</p> : <><p>Choose the account for the workspace <strong>{org.name}</strong>.</p>
            <ul className="account-list">{choices.map(account => <li key={account.installation_id}><strong>{account.account_login}</strong>{' '}
              {account.state === 'ready' ? <button className="button primary" disabled={action.busy} onClick={() => choose(account.installation_id, account.account_login)}>Connect {account.account_login}</button>
                : <span className="tag">{states[account.state]}</span>}</li>)}</ul></>
            : found.data.unconfirmed.length === 0 && <p className="notice warning" role="status">You signed in as {found.data.github_login}, but the App is not installed on an account you administer. Install it first, then connect again.</p>}
          {found.data.unconfirmed.length > 0 && <p className="notice warning" role="status">GitHub could not confirm your role in {found.data.unconfirmed.join(', ')}, because the App may not read the members there yet. An owner of the organization opens Settings, then GitHub Apps, and accepts the new permission. Then choose “Check again”.</p>}
          {found.data.refused.length > 0 && <p className="muted">You are not an admin of {found.data.refused.join(', ')}. Ask an admin of that account to connect it.</p>}
          <div className="button-row">{found.data.accounts.length === 0 && found.data.unconfirmed.length === 0 && signIn}{install}{(found.data.accounts.length > 0 || found.data.unconfirmed.length > 0) && <button className="button secondary" disabled={action.busy} onClick={start}>Check again</button>}<button className="button secondary" onClick={() => setParams(old => { const next = new URLSearchParams(old); next.delete('github'); return next; }, { replace: true })}>Done</button></div></>}
      </>
      : active.length > 0 ? <details open={!!result}><summary>Connect another account or add repositories</summary>{steps}</details> : steps}
  </section>;
}
