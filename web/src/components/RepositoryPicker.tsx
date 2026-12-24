import { useEffect, useId, useRef, useState } from 'react';
import { Globe, Lock, RefreshCw } from 'lucide-react';
import { repositoriesSchema, type Installation, type ListedRepository } from '../api';
import { brand } from '../brand';
import { useResource } from '../hooks';
import { ErrorNotice, Loading } from './UI';

const pageSize = 20;

export function RepositoryPicker({ organizationId, projectId, installations, busy, onConnect }: {
  organizationId: string; projectId: string; installations: Installation[]; busy: boolean;
  onConnect: (installationId: number, repository: ListedRepository) => void;
}) {
  const id = useId();
  const active = installations.filter(item => item.status === 'active');
  const [chosen, setChosen] = useState('');
  const installation = active.find(item => String(item.id) === chosen) ?? (active.length === 1 ? active[0] : undefined);
  const [text, setText] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  // Set by "Refresh list" for that one request; any other change of the list clears it.
  const [refresh, setRefresh] = useState(0);
  const count = useRef(0);
  const [selected, setSelected] = useState<ListedRepository | null>(null);
  const [confirming, setConfirming] = useState(false);
  useEffect(() => {
    const next = text.trim();
    if (next === query) return;
    const timer = setTimeout(() => { setQuery(next); setPage(1); setRefresh(0); }, 250);
    return () => clearTimeout(timer);
  }, [text, query]);
  const url = installation ? `/api/organizations/${encodeURIComponent(organizationId)}/github/installations/${installation.id}/repositories?${new URLSearchParams({
    q: query, page: String(page), per_page: String(pageSize), ...(refresh ? { refresh: 'true', n: String(refresh) } : {}),
  }).toString()}` : null;
  const list = useResource(url, repositoriesSchema);
  // The previous page stays visible while the next one loads, so focus is not lost.
  const [last, setLast] = useState<typeof list.data>(null);
  useEffect(() => { if (list.data) setLast(list.data); else if (list.error) setLast(null); }, [list.data, list.error]);
  const data = list.data ?? (list.loading ? last : null);
  const pages = data ? Math.max(1, Math.ceil(data.total / pageSize)) : 1;
  function reset() { setSelected(null); setConfirming(false); }
  function turn(to: number) { if (list.loading || to < 1 || to > pages) return; setPage(to); setRefresh(0); reset(); }
  function taken(item: ListedRepository) { return item.in_use && !(item.connected_project?.id === projectId && !item.connected_project.active); }

  if (!active.length) return <p className="notice">No active verified installation is available. Complete steps 1 and 2 above first.</p>;
  return <div className="repository-picker">
    {active.length > 1 && <label>GitHub account<select value={installation ? String(installation.id) : ''} onChange={event => { setChosen(event.target.value); setPage(1); setRefresh(0); setLast(null); reset(); }}>
      <option value="">Select an account</option>{active.map(item => <option value={item.id} key={item.id}>{item.account_login}</option>)}
    </select></label>}
    {active.length === 1 && <p>GitHub account: <strong>{installation?.account_login}</strong></p>}
    {installation && <>
      <div className="repository-search"><label htmlFor={`${id}-search`}>Search repositories</label>
        <input id={`${id}-search`} type="search" autoComplete="off" maxLength={100} placeholder="Type part of a name" value={text} onChange={event => { setText(event.target.value); reset(); }} />
        <button type="button" className="button secondary" disabled={list.loading} onClick={() => { count.current += 1; setRefresh(count.current); setPage(1); reset(); }}><RefreshCw size={16} aria-hidden="true" />Refresh list</button>
      </div>
      <ErrorNotice error={list.error} retry={list.reload} />
      {list.loading && !data && <Loading>Loading repositories…</Loading>}
      {data && data.available === 0 && <div className="notice"><p>The GitHub App cannot see any repository in <strong>{installation.account_login}</strong>. On GitHub, open the App installation, add the repositories you want to check, then choose “Refresh list”.</p></div>}
      {data && data.available > 0 && data.total === 0 && <p className="notice">No repository matches “{query}”. {data.truncated ? 'This account has more repositories than the 2000 that are listed, so the repository may exist without being shown. Ask the operator for help with connecting it.' : 'Repositories missing from this list are not selected in the App installation on GitHub.'}</p>}
      {data && data.total > 0 && <>
        <p className="muted" role="status">{data.total === data.available ? `${data.total} repositories` : `${data.total} of ${data.available} repositories match`}{data.truncated && ' · the list is cut at the first 2000; search by name is limited to those'}</p>
        <fieldset className="repository-list"><legend className="sr-only">Repositories of {installation.account_login}</legend>
          {data.repositories.map(item => <label key={item.id} className={`repository-option${selected?.id === item.id ? ' selected' : ''}`}>
            <input type="radio" name={`${id}-repository`} checked={selected?.id === item.id} disabled={taken(item)} onChange={() => { setSelected(item); setConfirming(false); }} />
            <span className="repository-name"><span className="muted">{item.owner}/</span><strong>{item.name}</strong></span>
            <span className="tag">{item.private ? <Lock size={12} aria-hidden="true" /> : <Globe size={12} aria-hidden="true" />}{item.private ? 'Private' : 'Public'}</span>
            {taken(item) && <span className="muted">{item.connected_project ? item.connected_project.active ? `Connected to ${item.connected_project.name}` : `Belongs to ${item.connected_project.name} (disconnected). Connect it again in that project.` : 'Already in use'}</span>}
          </label>)}
        </fieldset>
        {pages > 1 && <nav className="pagination" aria-label="Repository pages"><button type="button" className="button secondary" aria-disabled={page <= 1 || list.loading} onClick={() => turn(page - 1)}>Previous</button><span role="status">{list.loading ? 'Loading page…' : `Page ${data.page} of ${pages}`}</span><button type="button" className="button secondary" aria-disabled={page >= pages || list.loading} onClick={() => turn(page + 1)}>Next</button></nav>}
      </>}
      {selected && !confirming && <button type="button" className="button primary" onClick={() => setConfirming(true)}>Connect {selected.full_name}</button>}
      {selected && confirming && <div className="notice confirm-connect" role="group" aria-label="Confirm connection"><span>{brand.name} will check every pull request in <strong>{selected.full_name}</strong> ({selected.private ? 'private' : 'public'}) and publish a check and a comment there. Access is verified again with GitHub before connecting.</span>
        <button type="button" className="button primary" disabled={busy} onClick={() => onConnect(installation.id, selected)}>Confirm connection</button>
        <button type="button" className="button secondary" disabled={busy} onClick={() => setConfirming(false)}>Cancel</button></div>}
    </>}
  </div>;
}
