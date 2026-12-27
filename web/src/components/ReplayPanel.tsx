import { useEffect, useState } from 'react';
import { z } from 'zod';
import { History } from 'lucide-react';
import { ApiError, canAnalyze, request, safeGitHubUrl, type Role } from '../api';
import { brand } from '../brand';
import { useAction } from '../hooks';
import { shortHeadline } from './PathWorkbench';
import { Decision, ErrorNotice, Loading } from './UI';

const rowSchema = z.object({
  number: z.number().int(), title: z.string(), url: z.string(), merged_at: z.string(), commit: z.string(),
  status: z.enum(['waiting', 'checked', 'unchecked']),
  decision: z.string().nullable(), headline: z.string().nullable(), topics: z.array(z.string()),
  places: z.array(z.object({ address: z.string(), text: z.string(), topic: z.string() })), places_total: z.number().int(),
  reason: z.string().nullable(),
});
export const replaySchema = z.object({
  status: z.enum(['none', 'waiting', 'running', 'finished', 'stopped']), reason: z.string().nullable(),
  branch: z.string().nullable(), root: z.string().nullable(),
  started_at: z.number().nullable(), finished_at: z.number().nullable(), next_allowed_at: z.number().nullable(),
  all_inspected: z.boolean(), skipped: z.number().int(), rows: z.array(rowSchema),
});
type Replay = z.infer<typeof replaySchema>;
type Row = z.infer<typeof rowSchema>;

const POLL_MS = 4000;
const ORDER = ['BLOCK CHANGE', 'REVIEW REQUIRED', 'SAFE TO MERGE'];
const NAMES: Record<string, string> = { 'BLOCK CHANGE': 'BLOCK', 'REVIEW REQUIRED': 'REVIEW', 'SAFE TO MERGE': 'SAFE' };
const active = (replay: Replay | null) => replay?.status === 'waiting' || replay?.status === 'running';

function Change({ row, over }: { row: Row; over: boolean }) {
  let link: string | null = null;
  try { link = safeGitHubUrl(row.url); } catch { /* only github.com is linked */ }
  const name = `#${row.number} ${row.title}`;
  const more = row.places_total - row.places.length;
  return <li>
    <div className="replay-head"><strong>{link ? <a href={link} target="_blank" rel="noreferrer">{name}</a> : name}</strong>
      {row.status === 'checked' && row.decision ? <Decision decision={row.decision} />
        : <span className="tag">{row.status === 'waiting' ? over ? 'Not reached' : 'Waiting' : 'Not checked'}</span>}</div>
    <p className="muted">Merged {new Date(row.merged_at).toLocaleDateString()}</p>
    {row.headline && <p>{shortHeadline(row.headline, row.places)}</p>}
    {row.status === 'unchecked' && row.reason && <p>{row.reason}</p>}
    {row.places.length > 0 && <details><summary>{row.places_total === 1 ? 'The place to look at' : `The ${row.places_total} places to look at`}</summary>
      <ul>{row.places.map(place => <li key={`${place.address}-${place.text}`}><code>{place.address}</code> <span>{place.text} ({place.topic})</span></li>)}</ul>
      {more > 0 && <p className="muted">And {more} more.</p>}</details>}
  </li>;
}

function Result({ replay }: { replay: Replay }) {
  const checked = replay.rows.filter(row => row.status === 'checked');
  const missed = replay.rows.filter(row => row.status === 'unchecked' || row.status === 'waiting').length;
  const counts = ORDER.map(decision => [NAMES[decision], checked.filter(row => row.decision === decision).length] as const);
  const over = !active(replay);
  const folder = !replay.root || replay.root === '.' ? 'the top folder' : `the folder ${replay.root}`;
  const newest = replay.all_inspected || !replay.branch ? null : <p className="muted">Only the 100 closed pull requests that were updated last were searched. A merged one can be missing here.</p>;
  if (over && !replay.rows.length && replay.skipped) return <><p>{replay.skipped === 1 ? 'The one merged pull request that was found did not change' : `None of the ${replay.skipped} merged pull requests that were found changed`} Terraform in {folder}. If your Terraform is in another folder, change “Terraform root” in Settings.</p>{newest}</>;
  if (over && !replay.rows.length) return replay.status === 'finished'
    ? <><p>No merged pull request was found for the branch {replay.branch}.</p>{newest}</> : null;
  return <>
    {over && checked.length > 0 && <p className="replay-counts">{counts.map(([name, count]) => <span key={name}><strong>{count}</strong> {name}</span>)}{missed > 0 && <span><strong>{missed}</strong> not checked</span>}</p>}
    <ul className="replay-list">{replay.rows.map(row => <Change key={row.number} row={row} over={over} />)}</ul>
    {over && replay.skipped > 0 && <p className="muted">{replay.skipped} other merged pull request{replay.skipped === 1 ? '' : 's'} changed no Terraform there and {replay.skipped === 1 ? 'is' : 'are'} not listed.</p>}
    {over && newest}
    {over && checked.length > 0 && <p className="muted">These are today’s rules on the pull requests as they were merged into {replay.branch}, in {folder}. A block may have been intended. SAFE means that no reason to stop was found in what {brand.name} covers. It is no proof that a change was secure.</p>}
  </>;
}

/** What the check would have said about the pull requests that the team merged last. */
export function ReplayPanel({ projectId, role }: { projectId: string; role?: Role }) {
  const url = `/api/projects/${encodeURIComponent(projectId)}/replay`;
  const [replay, setReplay] = useState<Replay | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [off, setOff] = useState(false);
  const [round, setRound] = useState(0);
  const action = useAction();
  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        // A page in the background asks nothing, and goes on when somebody looks at it again.
        if (!document.hidden || !round) {
          const next = await request(url, replaySchema, { signal: controller.signal });
          if (controller.signal.aborted) return;
          setReplay(next); setError(null);
          if (!active(next)) return;
        }
        timer = setTimeout(() => { void poll(); }, POLL_MS);
      } catch (err) {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && (err.status === 404 || err.status === 409)) setOff(true);
        else setError(err instanceof Error ? err : new Error('Could not read the result.'));
      }
    }
    void poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [url, round]);
  const next = replay?.next_allowed_at ?? 0;
  const [, setNow] = useState(0);
  useEffect(() => {   // the button comes back by itself
    const left = next * 1000 - Date.now();
    if (left <= 0) return;
    const timer = setTimeout(() => setNow(Date.now()), left + 500);
    return () => clearTimeout(timer);
  }, [next]);
  if (off) return null;
  const working = active(replay);
  const done = replay?.rows.filter(row => row.status !== 'waiting').length ?? 0;
  const wait = next * 1000 > Date.now() ? new Date(next * 1000) : null;
  const again = !!replay && replay.status !== 'none';
  if (replay && !again && !canAnalyze(role)) return null;
  return <section className="panel" aria-labelledby="replay-title"><h2 id="replay-title">Check your last merged changes</h2>
    <p>See what {brand.name} would have said about your last merged pull requests, up to five that changed Terraform. This uses none of your monthly changes and writes nothing to GitHub.</p>
    <ErrorNotice error={error} retry={() => setRound(n => n + 1)} /><ErrorNotice error={action.error} />
    {!replay && !error && <Loading>Looking for an earlier result…</Loading>}
    {working && <Loading>{replay?.status === 'waiting' ? 'Waiting until the checks of open pull requests are done…' : `Checked ${done} of ${replay?.rows.length || 5}…`}</Loading>}
    {replay?.status === 'stopped' && <p className="notice" role="status">{replay.reason ?? 'The check stopped before the end.'}</p>}
    {again && <Result replay={replay} />}
    {replay && !working && canAnalyze(role) && (wait
      ? <p className="muted">You can start it again at {wait.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}. The result stays here for about an hour.</p>
      : <button className="button primary" disabled={action.busy} onClick={() => { void action.run(async () => {
          setReplay(await request(url, replaySchema, { method: 'POST' })); setError(null); setRound(n => n + 1);
        }); }}><History size={16} aria-hidden="true" />{again ? 'Check them again' : 'Check them now'}</button>)}
  </section>;
}
