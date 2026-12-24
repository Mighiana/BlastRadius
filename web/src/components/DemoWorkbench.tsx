import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { Check, ChevronDown, Info, Layers, Play, RotateCcw, Wrench } from 'lucide-react';
import { ApiError, reportSchema, request, type Report, type Stage } from '../api';
import { changePairs, primaryPath } from './reportModel';

const STAGES: Array<[Stage, string]> = [['safe', 'Before'], ['risky', 'Risky change'], ['remediated', 'After the fix']];
const WARMING_RETRY_MS = 1500;
const WARMING_RETRIES = 20;

/** Loads one stage at a time from the engine and keeps the last answer on screen while the next one loads. */
export function useDemo(scenario: string) {
  const [stage, setStage] = useState<Stage>('risky');
  const [reports, setReports] = useState<Record<string, Report>>({});
  const [shown, setShown] = useState('');
  const [error, setError] = useState<Error | null>(null);
  const [attempt, setAttempt] = useState(0);
  const key = `${scenario}/${stage}`;
  const cached = reports[key];
  useEffect(() => {
    setError(null);
    if (cached) { setShown(key); return; }
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    let tries = 0;
    async function load() {
      try {
        const report = await request(`/api/demo/${encodeURIComponent(scenario)}?stage=${stage}`, reportSchema, { signal: controller.signal });
        if (!controller.signal.aborted) setReports(current => ({ ...current, [key]: report }));
      } catch (err) {
        if (controller.signal.aborted) return;
        // Right after the service starts, the engine is still computing the examples.
        if (err instanceof ApiError && err.code === 'demos_warming' && tries++ < WARMING_RETRIES) timer = setTimeout(() => { void load(); }, WARMING_RETRY_MS);
        else setError(err instanceof Error ? err : new Error('Request failed.'));
      }
    }
    void load();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [scenario, stage, key, cached, attempt]);
  const risky = reports[`${scenario}/risky`];
  const report = cached ?? (shown.startsWith(`${scenario}/`) ? reports[shown] : undefined);
  return {
    stage, setStage, risky, error, report: error ? undefined : report, loading: !cached && !error,
    reload: useCallback(() => setAttempt(value => value + 1), []),
    reference: stage === 'safe' && risky ? { path: primaryPath(risky), pairs: changePairs(risky.responsible_changes) } : undefined,
  };
}

export function StageSwitch({ stage, stages = STAGES.map(([value]) => value), onChange }: { stage: Stage; stages?: string[]; onChange: (stage: Stage) => void }) {
  const shown = STAGES.filter(([value]) => stages.includes(value));
  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const current = shown.findIndex(([value]) => value === stage);
    const target = { ArrowRight: current + 1, ArrowDown: current + 1, ArrowLeft: current + shown.length - 1, ArrowUp: current + shown.length - 1, Home: 0, End: shown.length - 1 }[event.key];
    if (target === undefined) return;
    event.preventDefault();
    const index = target % shown.length;
    onChange(shown[index]![0]);
    event.currentTarget.querySelectorAll('button')[index]?.focus();
  }
  return <div className={shown.length < 3 ? 'wb-switch two' : 'wb-switch'} role="radiogroup" aria-label="Demo stage" onKeyDown={onKeyDown}>
    {shown.map(([value, label]) => <button type="button" role="radio" key={value} aria-checked={stage === value} tabIndex={stage === value ? 0 : -1} onClick={() => onChange(value)}>{shown.length < 3 && value === 'risky' ? 'After' : label}</button>)}
  </div>;
}

export function StageAction({ stage, loading, harmless, onChange }: { stage: Stage; loading: boolean; harmless?: boolean; onChange: (stage: Stage) => void }) {
  const [next, Icon, label] = stage === 'risky' ? ['remediated', Wrench, 'Apply the fix'] as const
    : stage === 'remediated' ? ['risky', RotateCcw, 'Undo'] as const : ['risky', Play, harmless ? 'Show the change' : 'Show risky change'] as const;
  return <button type="button" className={`button ${stage === 'remediated' ? 'secondary' : 'primary'}`} aria-disabled={loading} onClick={() => { if (!loading) onChange(next); }}><Icon size={18} aria-hidden="true" />{label}</button>;
}

export type Example = { id: string; title: string; kind: string };
export function ExamplePicker({ examples, value, onChange }: { examples: Example[]; value: string; onChange: (id: string) => void }) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const toggle = useRef<HTMLButtonElement>(null);
  const listId = useId();
  const current = examples.find(example => example.id === value);
  useEffect(() => {
    if (!open) return;
    const buttons = root.current?.querySelectorAll<HTMLButtonElement>('.wb-options button');
    [...buttons ?? []].find(button => button.getAttribute('aria-pressed') === 'true')?.focus();
    const outside = (event: Event) => { if (!root.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener('pointerdown', outside);
    document.addEventListener('focusin', outside);
    return () => { document.removeEventListener('pointerdown', outside); document.removeEventListener('focusin', outside); };
  }, [open]);
  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === 'Escape' && open) { event.preventDefault(); setOpen(false); toggle.current?.focus(); return; }
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    if (!open) { setOpen(true); return; }
    const buttons = [...root.current?.querySelectorAll<HTMLButtonElement>('.wb-options button') ?? []];
    const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const target = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 : (index + (event.key === 'ArrowDown' ? 1 : buttons.length - 1)) % buttons.length;
    buttons[target]?.focus();
  }
  return <div className="wb-picker" ref={root} onKeyDown={onKeyDown}>
    <button type="button" ref={toggle} className="wb-title" aria-expanded={open} aria-controls={listId} aria-label={`Choose example: ${current?.title ?? 'Loading'}`} onClick={() => setOpen(!open)}>
      <Layers size={22} aria-hidden="true" /><span>{current?.title ?? 'Loading examples…'}</span><ChevronDown size={18} aria-hidden="true" /></button>
    <div className="wb-options" id={listId} role="group" aria-label="Demo scenario" hidden={!open}>
      {examples.map(example => <button type="button" key={example.id} aria-pressed={example.id === value} onClick={() => { setOpen(false); onChange(example.id); toggle.current?.focus(); }}>
        <span><strong>{example.title}</strong><small>{example.kind}</small></span><Check size={18} aria-hidden="true" /></button>)}
    </div>
  </div>;
}

export const SimulationNote = () => <p><Info size={17} aria-hidden="true" />Simulation only. Nothing in a real cloud account changes.</p>;

/** Tells screen readers the new answer when the stage changes. */
export function StageStatus({ stage, report, loading }: { stage: Stage; report: Report | undefined; loading: boolean }) {
  const name = STAGES.find(([value]) => value === stage)?.[1];
  return <p className="sr-only" role="status">{loading || !report ? '' : `${name}. ${stage === 'safe' ? 'Baseline' : report.decision}. Heuristic score ${report.score.after}.`}</p>;
}
