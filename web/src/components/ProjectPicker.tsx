import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { canManage, projectSchema, projectsSchema, type Organization } from '../api';
import { useResource } from '../hooks';
import { ErrorNotice, Loading } from './UI';

const pageSize = 100;

export function useProjectSelection(organization: Organization | undefined) {
  const [params, setParams] = useSearchParams();
  const [pagination, setPagination] = useState({ organizationId: organization?.id, page: 0 });
  const page = pagination.organizationId === organization?.id ? pagination.page : 0;
  const projects = useResource(organization ? `/api/projects?organization_id=${encodeURIComponent(organization.id)}&limit=${pageSize}&offset=${page * pageSize}` : null, projectsSchema);
  const selected = params.get('project');
  const listed = projects.data?.projects.find(item => item.id === selected);
  const linkedProject = useResource(selected && !listed && !projects.loading ? `/api/projects/${encodeURIComponent(selected)}` : null, projectSchema);
  const linked = linkedProject.data?.organization_id === organization?.id ? linkedProject.data : null;
  const project = selected ? listed ?? linked ?? undefined : projects.data?.projects[0];
  const choices = linked && !listed ? [linked, ...(projects.data?.projects ?? [])] : projects.data?.projects ?? [];
  function changePage(next: number) {
    if (project && !selected) {
      const nextParams = new URLSearchParams(params);
      nextParams.set('organization', project.organization_id);
      nextParams.set('project', project.id);
      setParams(nextParams);
    }
    setPagination({ organizationId: organization?.id, page: next });
  }
  return { organization, projects, linkedProject, project, choices, page, changePage,
    hasNext: projects.data?.projects.length === pageSize,
    select: (id: string) => setParams({ organization: organization?.id ?? '', project: id }) };
}
export function ProjectPagination({ selection }: { selection: ReturnType<typeof useProjectSelection> }) {
  if (!selection.page && !selection.hasNext) return null;
  return <nav className="pagination" aria-label="Project pages">
    <button className="button secondary" disabled={!selection.page || selection.projects.loading} onClick={() => selection.changePage(selection.page - 1)}>Previous projects</button>
    <span>Project page {selection.page + 1}</span>
    <button className="button secondary" disabled={!selection.hasNext || selection.projects.loading} onClick={() => selection.changePage(selection.page + 1)}>Next projects</button>
  </nav>;
}
export function ProjectPicker({ selection }: { selection: ReturnType<typeof useProjectSelection> }) {
  return <><ErrorNotice error={selection.projects.error} retry={selection.projects.reload} />
    <ErrorNotice error={selection.linkedProject.error} retry={selection.linkedProject.reload} />
    {selection.projects.loading && <Loading>Loading projects…</Loading>}
    {selection.projects.data?.projects.length === 0 && (selection.page ? <p className="notice">No projects on this page. Go back to the previous page.</p>
      : <section className="panel" aria-labelledby="first-project"><h2 id="first-project">Next step: create a project</h2><p>A project holds the results of one Terraform folder. {canManage(selection.organization?.role) ? 'Create one, then come back to this page.' : 'Ask an owner or admin of this workspace to create one.'}</p>
        {canManage(selection.organization?.role) && <Link className="button primary" to={`/dashboard?organization=${encodeURIComponent(selection.organization?.id ?? '')}`}>Create a project</Link>}</section>)}
    {!!selection.choices.length && <label className="project-picker">Project<select value={selection.project?.id ?? ''} onChange={e => selection.select(e.target.value)}>{!selection.project && <option value="" disabled>Select an available project</option>}{selection.choices.map(project => <option value={project.id} key={project.id}>{project.name}{project.archived_at ? ' · archived' : ''}</option>)}</select></label>}
    <ProjectPagination selection={selection} />
  </>;
}
