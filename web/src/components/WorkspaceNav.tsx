import { useEffect, useRef } from 'react';
import { NavLink, useLocation, useSearchParams } from 'react-router-dom';
import { canManage } from '../api';
import { useOrganization, useSession } from '../session';

export function WorkspaceNav() {
  const { session } = useSession();
  const { organization, selectOrganization } = useOrganization();
  const [params, setParams] = useSearchParams();
  const requested = params.get('organization');
  useEffect(() => {
    if (requested && session?.organizations.some(org => org.id === requested)) selectOrganization(requested);
  }, [requested, selectOrganization, session]);
  const menu = useRef<HTMLElement>(null);
  const { pathname } = useLocation();
  useEffect(() => {
    // On a phone the menu is wider than the screen. Show the open page in it, also after the phone is turned.
    const show = () => {
      const open = menu.current?.querySelector<HTMLElement>('.active');
      if (menu.current && open) menu.current.scrollLeft = open.offsetLeft - menu.current.offsetLeft - 48;
    };
    show();
    let width = window.innerWidth;
    const resized = () => { if (window.innerWidth !== width) { width = window.innerWidth; show(); } };
    window.addEventListener('resize', resized);
    return () => window.removeEventListener('resize', resized);
  }, [pathname, organization?.id, organization?.role]);
  const context = new URLSearchParams();
  if (organization) context.set('organization', organization.id);
  const project = params.get('project');
  if (organization && project) context.set('project', project);
  const search = context.size ? `?${context}` : '';
  return <div className="panel workspace-navigation">
    {requested && !organization && <p className="notice">Workspace unavailable. Choose a workspace you can access.</p>}
    <label>Workspace<select value={organization?.id ?? ''} onChange={event => {
      selectOrganization(event.target.value); setParams({ organization: event.target.value });
    }}>{!session?.organizations.length && <option value="">No workspace</option>}{session?.organizations.map(org => <option value={org.id} key={org.id}>{org.name} · {org.role}</option>)}</select></label>
    <nav ref={menu} aria-label="Workspace navigation">
      <NavLink to={`/overview${search}`}>Overview</NavLink><NavLink to={`/dashboard${search}`}>Analyze</NavLink><NavLink to={`/history${search}`}>History</NavLink>
      <NavLink to={`/settings${search}`}>Settings</NavLink><NavLink to={`/integrations${search}`}>GitHub</NavLink>
      {canManage(organization?.role) && <NavLink to={`/team${search}`}>Team</NavLink>}
      <NavLink to={`/billing${search}`}>Usage</NavLink><NavLink to={`/account${search}`}>Account</NavLink>
    </nav>
  </div>;
}
