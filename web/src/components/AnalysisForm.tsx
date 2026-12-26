import { useMemo, useState, type ChangeEvent, type FormEvent } from 'react';
import { FileUp, Play, X } from 'lucide-react';
import { z } from 'zod';
import { demoFilesSchema, jobSchema, request, type AnalysisInput, type Job } from '../api';
import { fileLabels, planLabels, type Labels } from './analysisLabels';
import { ErrorNotice } from './UI';

export function validateFiles(files: Record<string, string>) {
  const entries = Object.entries(files);
  if (!entries.length) throw new Error('Select at least one .tf file for both Before and After. To test one edit, upload the same files to both sides, then change the text on the After side.');
  if (entries.length > 60) throw new Error('Each side supports up to 60 Terraform files.');
  for (const [name, text] of entries) {
    const lower = name.toLowerCase();
    if (lower.endsWith('.zip')) throw new Error('ZIP files are not supported. Unzip the folder and choose .tf files.');
    if (lower.endsWith('.tfvars') || lower.endsWith('.tfvars.json')) throw new Error('Do not upload .tfvars files. They can contain secrets. Choose .tf files, or use the Plan JSON tab.');
    if (lower.endsWith('.tfstate') || lower.endsWith('.tfstate.backup')) throw new Error('State files (.tfstate) are not supported. Choose .tf files, or use the Plan JSON tab.');
    if (lower.endsWith('.tfplan') || lower.endsWith('.plan')) throw new Error('Binary plan files are not supported. Run terraform show -json plan.out > plan.json and upload it on the Plan JSON tab.');
    if (name.length > 103) throw new Error('Filename is too long. Shorten it to 100 characters or fewer.');
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\.tf$/.test(name) || name.includes('..')) {
      throw new Error('Choose plain .tf files with simple names (letters, numbers, dots, hyphens, underscores).');
    }
    if (text.includes('\0')) throw new Error('Terraform files must be plain text.');
  }
}
const planShape = z.object({
  planned_values: z.record(z.string(), z.unknown()).optional(),
  resource_changes: z.array(z.object({
    address: z.string().min(1),
    change: z.object({ actions: z.array(z.string()) }).passthrough(),
  }).passthrough()).optional(),
}).passthrough();
export function validatePlan(text: string): Record<string, unknown> {
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { throw new Error('The plan is not valid JSON. Upload output from terraform show -json.'); }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Provide a Terraform show -json plan containing planned_values or resource_changes.');
  }
  if (!('planned_values' in parsed) && !('resource_changes' in parsed)) {
    if ('terraform_version' in parsed && 'resources' in parsed) {
      throw new Error('This looks like a Terraform state file, not a plan. Run terraform show -json plan.out > plan.json and upload that file.');
    }
    throw new Error('Provide a Terraform show -json plan containing planned_values or resource_changes.');
  }
  if (!planShape.safeParse(parsed).success) throw new Error('Invalid Terraform plan structure. Use unmodified terraform show -json output.');
  return parsed as Record<string, unknown>;
}
function FileEditor({ title, files, setFiles, disabled, onReading }: {
  title: string; files: Record<string, string>; setFiles: (files: Record<string, string>) => void; disabled: boolean; onReading: (change: 1 | -1) => void;
}) {
  const [selected, setSelected] = useState('');
  const [error, setError] = useState<Error | null>(null);
  const [reading, setReading] = useState(false);
  const names = Object.keys(files);
  const current = names.includes(selected) ? selected : names[0];
  async function upload(event: ChangeEvent<HTMLInputElement>) {
    const list = Array.from(event.target.files ?? []);
    event.target.value = '';
    if (!list.length) return;
    setError(null); setReading(true); onReading(1);
    try {
      if (list.length > 60 || list.reduce((total, file) => total + file.size, 0) > 1_048_576) throw new Error('Choose up to 60 files with less than 1 MB in total.');
      if (new Set(list.map(file => file.name)).size !== list.length) throw new Error('Duplicate filenames are not supported.');
      const uploaded = Object.fromEntries(await Promise.all(list.map(async file => [file.name, await file.text()] as const)));
      validateFiles(uploaded);
      setFiles(uploaded); setSelected(list[0]?.name ?? '');
    } catch (err) { setError(err instanceof Error ? err : new Error('Could not read the selected files.')); }
    finally { setReading(false); onReading(-1); }
  }
  return <fieldset className="file-editor" disabled={disabled || reading}><legend>{title}</legend>
    <label className="upload"><FileUp size={20} aria-hidden="true" /><span>{reading ? 'Reading files…' : 'Choose .tf files'}<small>Up to 60 files</small></span>
      <input aria-label={`${title} Terraform files`} type="file" multiple accept=".tf" onChange={event => { void upload(event); }} /></label>
    {current && <><div className="file-toolbar"><label>{title} file<select value={current} onChange={e => setSelected(e.target.value)}>{names.map(name => <option key={name}>{name}</option>)}</select></label>
      <button type="button" className="icon-button" aria-label={`Remove ${current} from ${title}`} onClick={() => { const next = { ...files }; delete next[current]; setFiles(next); }}><X size={16} aria-hidden="true" /></button></div>
      <label className="sr-only" htmlFor={`${title}-source`}>{title} HCL</label><textarea id={`${title}-source`} spellCheck={false} value={files[current]} onChange={e => setFiles({ ...files, [current]: e.target.value })} rows={9} />
    </>}
    {!current && <button className="text-button" type="button" onClick={() => setFiles({ 'main.tf': '' })}>Or paste Terraform into a new main.tf</button>}
    <ErrorNotice error={error} />
  </fieldset>;
}
const RESOURCE_BLOCK = /^\s*(resource|module|data)\s+"/m;
const hasBlocks = (files: Record<string, string>) => Object.values(files).some(text => RESOURCE_BLOCK.test(text));
function sameFiles(a: Record<string, string>, b: Record<string, string>) {
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  return keysA.length > 0 && keysA.length === keysB.length && keysA.every(key => key in b && a[key] === b[key]);
}

export const FIRST_PROJECT = 'My first project';

/** Without a project, `createProject` makes one when the first check is sent. While `waiting`, the project is not known. */
export function AnalysisForm({ projectId, createProject, waiting = false, onSubmitted }: { projectId?: string; createProject?: () => Promise<string>; waiting?: boolean; onSubmitted: (job: Job, body: string) => void }) {
  const [mode, setMode] = useState<'hcl' | 'plan'>('hcl');
  const [before, setBefore] = useState<Record<string, string>>({});
  const [after, setAfter] = useState<Record<string, string>>({});
  const [plan, setPlan] = useState('');
  // Names the user typed. Without one, the name follows the current input.
  const [typed, setTyped] = useState<Partial<Labels>>({});
  const [example, setExample] = useState<{ before: Record<string, string>; after: Record<string, string> } | null>(null);
  const automatic = useMemo(() => {
    if (mode === 'plan') return planLabels(plan);
    if (example && sameFiles(before, example.before) && sameFiles(after, example.after)) return { base: 'example-baseline', candidate: 'example-public-ssh' };
    return fileLabels(before, after);
  }, [mode, plan, before, after, example]);
  const baseLabel = typed.base ?? automatic.base;
  const candidateLabel = typed.candidate ?? automatic.candidate;
  // What each load of the example replaced, the newest last. The example never touches the plan text.
  const [replaced, setReplaced] = useState<{ before: Record<string, string>; after: Record<string, string>; typed: typeof typed; mode: typeof mode; example: typeof example }[]>([]);
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  // Files or the example being read. Nothing can be sent or replaced meanwhile.
  const [pending, setPending] = useState(0);
  const reading = pending > 0;
  const track = (change: 1 | -1) => setPending(count => count + change);
  const nothingToAnalyze = mode === 'hcl' && (Object.keys(before).length > 0 || Object.keys(after).length > 0) && !hasBlocks(before) && !hasBlocks(after);
  const identical = mode === 'hcl' && !nothingToAnalyze && sameFiles(before, after);
  async function uploadPlan(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setError(null); track(1);
    try {
      if (file.size > 1_048_576) throw new Error('The plan must be smaller than 1 MB.');
      const text = await file.text(); validatePlan(text); setPlan(text);
    } catch (err) { setError(err instanceof Error ? err : new Error('Could not read this plan.')); }
    finally { track(-1); }
  }
  async function loadExample() {
    setError(null); track(1);
    try {
      const loaded = await request('/api/demo/public_ssh/files', demoFilesSchema);
      const files = [...Object.values(before), ...Object.values(after)].some(text => text.trim())
        && !(example && sameFiles(before, example.before) && sameFiles(after, example.after));
      if (files || typed.base !== undefined || typed.candidate !== undefined) setReplaced([...replaced, { before, after, typed, mode, example }]);
      setBefore(loaded.before_files);
      setAfter(loaded.after_files);
      setExample({ before: loaded.before_files, after: loaded.after_files });
      setTyped({});
      setMode('hcl');
    } catch (err) { setError(err instanceof Error ? err : new Error('Could not load the example.')); }
    finally { track(-1); }
  }
  async function runSubmit(allowIdentical = false) {
    if (waiting) return;
    setError(null); setBusy(true);
    try {
      if (!baseLabel.trim() || !candidateLabel.trim()) throw new Error('Give both sides a label.');
      // A project id has 36 characters. The size is checked with one, before a project is made.
      const labels = { project_id: projectId ?? '0'.repeat(36), base_label: baseLabel.trim(), candidate_label: candidateLabel.trim() };
      let payload: AnalysisInput;
      if (mode === 'hcl') {
        validateFiles(before); validateFiles(after);
        if (!allowIdentical && identical) return;
        payload = { ...labels, before_files: before, after_files: after };
      } else {
        if (!plan.trim()) throw new Error('Choose or paste a Terraform plan JSON file first.');
        payload = { ...labels, plan: validatePlan(plan) };
      }
      if (new TextEncoder().encode(JSON.stringify(payload)).length > 1_048_576) throw new Error('The files together are larger than 1 MB. Check a smaller Terraform folder.');
      // Only after the input is known to be fine, so that a mistake leaves no empty project behind.
      if (!projectId && createProject) payload.project_id = await createProject();
      const body = JSON.stringify(payload);
      const job = await request('/api/analyses', jobSchema, { method: 'POST', body });
      setTyped({});
      onSubmitted(job, body);
    } catch (err) { setError(err instanceof Error ? err : new Error('Submission failed.')); }
    finally { setBusy(false); }
  }
  function putBack() {
    const last = replaced.at(-1);
    if (!last) return;
    setBefore(last.before); setAfter(last.after); setTyped(last.typed); setMode(last.mode); setExample(last.example);
    setReplaced(replaced.slice(0, -1)); setError(null);
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    void runSubmit(false);
  }
  return <form className="panel analysis-form" onSubmit={submit}>
    <div className="panel-heading"><div><h2>New check</h2></div>
      <div className="segmented" role="group" aria-label="Input format">
        <button type="button" disabled={busy} aria-pressed={mode === 'hcl'} onClick={() => { setMode('hcl'); setError(null); }}>Terraform files (.tf)</button>
        <button type="button" disabled={busy} aria-pressed={mode === 'plan'} onClick={() => { setMode('plan'); setError(null); }}>Plan JSON</button>
      </div></div>
    <p className="muted form-hint">Before is what you have now. After is your change. Do not upload secrets. Upload .tf files from one folder here. For subfolders or local modules, use the command line tool or GitHub. <button className="text-button" type="button" disabled={busy || reading} onClick={() => { void loadExample(); }}>{reading ? 'Reading…' : 'Load an example'}</button></p>
    {!waiting && !projectId && createProject && <p className="muted form-hint">This check also creates a project named “{FIRST_PROJECT}” for its results. You can rename it in Settings.</p>}
    {replaced.length > 0 && <div className="notice" role="status"><span>The example replaced your input.</span> <button className="button secondary" type="button" disabled={busy || reading} onClick={putBack}>Put my input back</button></div>}
    <fieldset disabled={busy || reading} className="form-fields">
      <div className="form-grid"><label>Before label<input required maxLength={120} value={baseLabel} onChange={e => setTyped({ ...typed, base: e.target.value })} /></label><label>After label<input required maxLength={120} value={candidateLabel} onChange={e => setTyped({ ...typed, candidate: e.target.value })} /></label></div>
      {mode === 'hcl' ? <div className="form-grid"><FileEditor title="Before (current files)" files={before} setFiles={next => { setBefore(next); setError(null); }} disabled={busy} onReading={track} /><FileEditor title="After (your change)" files={after} setFiles={next => { setAfter(next); setError(null); }} disabled={busy} onReading={track} /></div>
        : <div className="plan-editor"><label className="upload"><FileUp size={20} aria-hidden="true" /><span>Choose Terraform plan JSON<input aria-label="Terraform plan file" type="file" accept=".json" onChange={event => { setError(null); void uploadPlan(event); }} /></span></label>
          <label htmlFor="terraform-plan">Plan JSON</label><textarea id="terraform-plan" rows={12} spellCheck={false} value={plan} onChange={e => { setPlan(e.target.value); setError(null); }} placeholder="Paste terraform show -json output" />
          <p className="muted">The plan contains both prior and proposed state. Source patch generation is unavailable for plan input.</p></div>}
    </fieldset>
    {nothingToAnalyze && <p className="notice warning" role="status">No <code>resource</code>, <code>module</code>, or <code>data</code> block was found in these files. You can still run the check, and the server will decide.</p>}
    {identical && <div className="notice warning" role="status"><span>Both sides are identical. Choose the changed file on the After side, or run it anyway.</span> <button className="button secondary" type="button" disabled={busy || reading || waiting} onClick={event => { if (event.currentTarget.form?.reportValidity()) void runSubmit(true); }}>Analyze anyway</button></div>}
    <ErrorNotice error={error} />
    <div className="submit-row"><span className="muted">{mode === 'hcl' ? 'Up to 60 files and 300 resources per side, 1 MB in total' : 'Up to 300 resources and 1 MB'}</span><button className="button primary" disabled={busy || reading || identical || waiting} type="submit"><Play size={16} aria-hidden="true" />{busy ? 'Submitting…' : waiting ? 'Loading projects…' : 'Analyze change'}</button></div>
  </form>;
}
