import { useState, type FormEvent } from 'react';
import { z } from 'zod';
import { ApiError, canManage, request, type Job } from '../api';
import { useResource } from '../hooks';
import { useSession } from '../session';
import { ErrorNotice, Loading } from './UI';

const approvalSchema = z.object({
  id: z.string(), analysis_id: z.string(), approved_by: z.object({ id: z.string(), name: z.string().nullable() }),
  reason: z.string(), decision: z.string(), candidate_sha: z.string().nullable(), created_at: z.number(),
});
const approvalsSchema = z.object({ approvals: z.array(approvalSchema) });
const savedSchema = z.object({ approval: approvalSchema });

// The server wants a letter or number that can be seen: Hangul fillers are letters without a shape.
const explains = (text: string) => /[\p{L}\p{N}]/u.test(text.replace(/[\u115f\u1160\u3164\uffa0]/g, ''));
const LONGEST = 500; // characters, as a reader counts them: a letter outside the basic plane is one
const LIMIT = 20; // the server keeps no more per check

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
  // A SAFE result needs no approval. Earlier ones stay readable.
  const written = [...reason.replace(/\s+/g, ' ').trim()].length;
  const needed = job.result?.decision !== 'SAFE TO MERGE';
  const full = list.length >= LIMIT;
  async function submit(event: FormEvent) {
    event.preventDefault();
    const text = reason.replace(/\s+/g, ' ').trim(); // the server keeps one line
    if (busy || !explains(text) || written > LONGEST) return;
    setBusy(true); setError(null);
    try {
      await request(url, savedSchema, { method: 'POST', body: JSON.stringify({ reason: text }) });
      setReason(''); approvals.reload();
    } catch (err) {
      setError(err instanceof Error ? err : new Error('Could not save the approval.'));
      if (err instanceof ApiError && err.status === 409) approvals.reload(); // somebody else was faster
    }
    finally { setBusy(false); }
  }
  if (!needed && !list.length && !approvals.error) return null;
  return <section className="panel" aria-label="Approvals"><h2>Who approved this change</h2>
    <p>This keeps a record of who accepted the risk, and why. The result and the check on GitHub stay the same.</p>
    <ErrorNotice error={approvals.error} retry={approvals.reload} />
    {approvals.loading && <Loading>Loading approvals…</Loading>}
    {approvals.data && !list.length && <p>Nobody has approved it yet.{mayApprove ? '' : ' An owner or admin of this workspace can do it.'}</p>}
    {list.length > 0 && <div className="management-list">{list.map(item => <article key={item.id}><div><strong>{item.approved_by.name || 'Name not available'}</strong>
      <p>{new Date(item.created_at * 1000).toLocaleString()}, result {item.decision}{item.candidate_sha && <>, commit <code>{item.candidate_sha.slice(0, 7)}</code></>}</p><p className="approval-reason">{item.reason}</p></div></article>)}</div>}
    {needed && mayApprove && !mine && full && <p>This check has {LIMIT} approvals. More are not saved.</p>}
    {approvals.data && needed && mayApprove && !mine && !full && <form className="settings-form" onSubmit={event => { void submit(event); }}>
      <label>Why is this change acceptable?<textarea rows={3} required value={reason} onChange={event => setReason(event.target.value)} aria-describedby={`approval-help-${job.id}`} /></label>
      <small id={`approval-help-${job.id}`}>Everyone in this workspace can read it. Do not write passwords or keys. It cannot be changed later, and stays in the activity log when the check is deleted.</small>
      {written > LONGEST - 100 && <p role="status">{written} of {LONGEST} characters{written > LONGEST ? '. Please shorten it.' : ''}</p>}
      <button className="button primary" disabled={busy || !explains(reason) || written > LONGEST}>{busy ? 'Saving…' : 'Approve and save the reason'}</button>
    </form>}
    <ErrorNotice error={error} />
  </section>;
}
