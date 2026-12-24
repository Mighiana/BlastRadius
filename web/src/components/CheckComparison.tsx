import { useState } from 'react';
import { historySchema, jobSchema, type Job } from '../api';
import { useResource } from '../hooks';
import { compareChecks, type Compared } from './comparison';
import { Decision, ErrorNotice, Loading } from './UI';

const when = (seconds: number) => new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const GROUPS: Array<[keyof Compared, string]> = [
  ['gone', 'No longer reported'], ['fresh', 'Reported for the first time'], ['still', 'Reported in both'],
];

function Changes({ title, changes, none }: { title: string; changes: Compared; none: string }) {
  const filled = GROUPS.filter(([key]) => changes[key].length);
  return <div className="comparison-part"><h3>{title}</h3>
    {!filled.length && <p className="muted">{none}</p>}
    {filled.map(([key, label]) => <div key={key} data-change={key}><h4>{label} ({changes[key].length})</h4>
      <ul>{changes[key].map((text, index) => <li key={index}>{text}</li>)}</ul></div>)}
  </div>;
}
function Side({ name, job }: { name: string; job: Job }) {
  return <div><h3>{name}</h3>{job.result && <Decision decision={job.result.decision} />}
    <p>{job.base_label} → {job.candidate_label}</p><small>{when(job.created_at)}{job.result && `, score ${job.result.score.after} of 100`}</small></div>;
}

export function CheckComparison({ job }: { job: Job }) {
  const [open, setOpen] = useState(false);
  const [otherId, setOtherId] = useState('');
  const history = useResource(open ? `/api/projects/${encodeURIComponent(job.project_id)}/analyses?limit=50&status=succeeded` : null, historySchema);
  const other = useResource(open && otherId ? `/api/analyses/${encodeURIComponent(otherId)}` : null, jobSchema);
  const choices = history.data?.analyses.filter(item => item.id !== job.id) ?? [];
  const [older, newer] = other.data && other.data.created_at > job.created_at ? [job, other.data] : [other.data, job];
  const result = older && newer ? compareChecks(older, newer) : null;
  return <details className="panel check-comparison" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Compare with another check</summary>
    <ErrorNotice error={history.error} retry={history.reload} />
    {history.loading && <Loading>Loading earlier checks…</Loading>}
    {history.data && !choices.length && <p className="muted">There is no other finished check in this project yet.</p>}
    {choices.length > 0 && <label>Other check<select value={otherId} onChange={event => setOtherId(event.target.value)}>
      <option value="">Choose a check</option>{choices.map(item => <option key={item.id} value={item.id}>{when(item.created_at)}: {item.base_label} → {item.candidate_label}{item.decision && ` (${item.decision})`}</option>)}
    </select></label>}
    {history.data && history.data.total > history.data.limit && <p className="muted">The newest {history.data.limit} checks are listed.</p>}
    <ErrorNotice error={other.error} retry={other.reload} />
    {other.loading && <Loading>Opening the other check…</Loading>}
    {other.data && !result && <p className="notice">The other check has no saved result to compare.</p>}
    {result && older && newer && <div className="comparison" role="region" aria-label="Comparison of two checks">
      <div className="comparison-sides"><Side name="Older check" job={older} /><Side name="Newer check" job={newer} /></div>
      {result.incomplete && <p className="notice">At least one of the checks is incomplete. “No longer reported” does not prove that a problem is gone.</p>}
      {result.policyChanged && <p className="notice">The two checks used different policy rules, which can also change the result.</p>}
      <Changes title="Critical paths to sensitive data" changes={result.paths} none="Neither check reported a new critical path." />
      <Changes title="Findings" changes={result.findings} none="Neither check reported a new finding." />
      <p className="muted">Each check lists only what its own change adds compared with its own starting version.</p>
    </div>}
  </details>;
}
