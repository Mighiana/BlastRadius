import { useState, type FormEvent } from 'react';
import { z } from 'zod';
import { canManage, request, type Job } from '../api';
import { useResource } from '../hooks';
import { useSession } from '../session';
import { ErrorNotice, Loading } from './UI';

const approvalSchema = z.object({
  id: z.string(), analysis_id: z.string(), approved_by: z.object({ id: z.string(), name: z.string().nullable() }),
  reason: z.string(), decision: z.string(), candidate_sha: z.string().nullable(), created_at: z.number(),
});
const approvalsSchema = z.object({ approvals: z.array(approvalSchema) });
const savedSchema = z.object({ approval: approvalSchema });

/** Who accepted a result that needs a person, and why. It never changes the result. */
export function Approvals({ job }: { job: Job }) {
  const { session, originMismatch } = useSession();
  const url = `/api/analyses/${encodeURIComponent(job.id)}/approvals`;
  const approvals = useResource(url, approvalsSchema);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const mayApprove = canManage(session?.organizations.find(item => item.id === job.organization_id)?.role) && !originMismatch;
  const list = approvals.data?.approvals ?? [];
  const mine = list.some(item => item.approved_by.id === session?.user?.id);
  async function submit(event: FormEvent) {
    event.preventDefault();
    const text = reason.replace(/\s+/g, ' ').trim(); // the server keeps one line
    if (busy || !text) return;
    setBusy(true); setError(null);
    try {
      await request(url, savedSchema, { method: 'POST', body: JSON.stringify({ reason: text }) });
      setReason(''); approvals.reload();
    } catch (err) { setError(err instanceof Error ? err : new Error('Could not save the approval.')); }
    finally { setBusy(false); }
  }
  return <section className="panel" aria-label="Approvals"><h2>Who approved this change</h2>
    <p>This keeps a record of who accepted the risk, and why. The result and the check on GitHub stay the same.</p>
    <ErrorNotice error={approvals.error} retry={approvals.reload} />
    {approvals.loading && <Loading>Loading approvals…</Loading>}
    {approvals.data && !list.length && <p>Nobody has approved it yet.{mayApprove ? '' : ' An owner or admin of this workspace can do it.'}</p>}
    {list.length > 0 && <div className="management-list">{list.map(item => <article key={item.id}><div><strong>{item.approved_by.name ?? 'Name not available'}</strong>
      <p>{new Date(item.created_at * 1000).toLocaleString()}, result {item.decision}</p><p className="approval-reason">{item.reason}</p></div></article>)}</div>}
    {approvals.data && mayApprove && !mine && <form className="settings-form" onSubmit={event => { void submit(event); }}>
      <label>Why is this change acceptable?<textarea rows={3} required maxLength={500} value={reason} onChange={event => setReason(event.target.value)} aria-describedby={`approval-help-${job.id}`} /></label>
      <small id={`approval-help-${job.id}`}>Everyone in this workspace can read it. Do not write passwords or keys. It cannot be changed later, and stays in the activity log when the check is deleted.</small>
      <button className="button primary" disabled={busy || !reason.trim()}>{busy ? 'Saving…' : 'Approve and save the reason'}</button>
    </form>}
    <ErrorNotice error={error} />
  </section>;
}
