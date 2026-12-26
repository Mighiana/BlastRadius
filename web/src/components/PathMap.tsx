import { Fragment, useState, type KeyboardEvent } from 'react';
import { ArrowRight, Tag, Unlink } from 'lucide-react';
import { certainty, linkLabel, nodeLabel, type PathLink, type PathStep } from './pathModel';

export type Selection = { kind: 'step' | 'link'; index: number };
export const sameSelection = (a: Selection | null, b: Selection | null) => a?.kind === b?.kind && a?.index === b?.index;

/** Line drawings for the map. Each one is drawn in the current text colour. */
export function NodeArt({ type }: { type: string }) {
  const art = type === 'INTERNET' ? <><circle cx="20" cy="20" r="16" fill="currentColor" fillOpacity=".08" /><ellipse cx="20" cy="20" rx="7" ry="16" /><path d="M4 20h32M7 11q13 6 26 0M7 29q13-6 26 0" /></>
    : type === 'SECURITY_GROUP' ? <><path d="M20 3.5C16 6.5 10 8 6.5 8v11C6.5 27 13 33 20 36.5 27 33 33.5 27 33.5 19V8C30 8 24 6.5 20 3.5Z" fill="currentColor" fillOpacity=".13" /><path d="M13.5 16h13v9h-13zM13.5 20.5h13M18 16v4.5m4 0V25" strokeWidth="1.7" /></>
      : type === 'EC2' ? <><g fill="currentColor" fillOpacity=".1"><rect x="4.5" y="6.5" width="31" height="11" rx="3" /><rect x="4.5" y="22.5" width="31" height="11" rx="3" /></g><path d="M21 12h9m-9 16h9" /><path d="M10.5 12h.2M10.5 28h.2" strokeWidth="3.6" /></>
        : type === 'IAM_ROLE' ? <><path d="M15.5 19A11 11 0 1 1 22 25.5L19 29h-4v4h-4v3H4v-6Z" fill="currentColor" fillOpacity=".12" /><circle cx="28" cy="12" r="3.2" /></>
          : type === 'SENSITIVE_DATA' ? <><rect x="6.5" y="16" width="27" height="20" rx="4" fill="currentColor" fillOpacity=".13" /><path d="M12 16v-5a8 8 0 0 1 16 0v5M20 27v3" /><circle cx="20" cy="24.5" r="2" fill="currentColor" /></>
            : type === 'S3_BUCKET' ? <><path d="m5 10 4 21c1.6 6 20.4 6 22 0l4-21" fill="currentColor" fillOpacity=".12" /><ellipse cx="20" cy="10" rx="15" ry="5.5" /><path d="M7.5 23c3 2 6 3 12.5 3s9.5-1 12.5-3" strokeWidth="1.8" /></>
              : <><path d="M20 4 34 12v16l-14 8-14-8V12Z" fill="currentColor" fillOpacity=".12" /><path d="m6 12 14 8 14-8M20 20v16" /></>;
  return <svg viewBox="0 0 40 40" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{art}</svg>;
}

export function PathMap({ steps, links, selected, unreachable, onSelect }: {
  steps: PathStep[]; links: PathLink[]; selected: Selection | null; unreachable: string;
  onSelect: (selection: Selection, opener: HTMLElement) => void;
}) {
  const [active, setActive] = useState(0);
  const total = steps.length + steps.filter((_, index) => links[index] && steps[index + 1]).length;
  const activeIndex = active < total ? active : 0;
  function moveFocus(event: KeyboardEvent<HTMLDivElement>) {
    const items = [...event.currentTarget.querySelectorAll('button')];
    const index = items.indexOf(event.target as HTMLButtonElement);
    const target = { ArrowRight: index + 1, ArrowDown: index + 1, ArrowLeft: index - 1, ArrowUp: index - 1, Home: 0, End: items.length - 1 }[event.key];
    if (target === undefined || index < 0 || !items[target]) return;
    event.preventDefault();
    setActive(target);
    items[target].focus();
  }
  let slot = 0;
  return <div className="wb-path" role="group" aria-label="Attack path" onKeyDown={moveFocus} style={{ '--steps': steps.length } as React.CSSProperties}>
    {steps.map((step, index) => {
      const link = links[index];
      const next = steps[index + 1];
      const isSelected = sameSelection(selected, { kind: 'step', index });
      const stepSlot = slot++;
      const linkSlot = link && next ? slot++ : -1;
      const isMarker = step.type === 'SENSITIVE_DATA';
      const caption = isMarker ? 'Sensitive tag' : step.name;
      return <Fragment key={step.id}>
        <button type="button" tabIndex={stepSlot === activeIndex ? 0 : -1} className={`wb-step${step.reachable ? '' : ' muted'}${isSelected ? ' selected' : ''}`} aria-expanded={isSelected}
          onFocus={() => setActive(stepSlot)}
          onClick={event => onSelect({ kind: 'step', index }, event.currentTarget)}>
          <span className="wb-art"><NodeArt type={step.type} /></span>
          <span className="wb-caption">
            <span className="wb-name">{caption}</span>
            <span className={`wb-hint${step.sensitive && step.reachable ? ' sensitive' : ''}`}>{!step.reachable
              ? <>{unreachable}{step.sensitive && <span className="sr-only">. Sensitive.</span>}</>
              : isMarker ? <><Tag size={14} aria-hidden="true" />Marked sensitive</> : step.sensitive ? <><Tag size={14} aria-hidden="true" />Sensitive</> : nodeLabel(step.type)}</span>
          </span>
        </button>
        {link && next && <LinkButton link={link} from={step.name} to={next.name} selected={sameSelection(selected, { kind: 'link', index })}
          tabIndex={linkSlot === activeIndex ? 0 : -1} onFocus={() => setActive(linkSlot)}
          onClick={opener => onSelect({ kind: 'link', index }, opener)} />}
      </Fragment>;
    })}
  </div>;
}

function LinkButton({ link, from, to, selected, tabIndex, onFocus, onClick }: { link: PathLink; from: string; to: string; selected: boolean; tabIndex: number; onFocus: () => void; onClick: (opener: HTMLElement) => void }) {
  const gone = link.state === 'removed' || link.state === 'absent';
  const label = link.state === 'removed' ? 'Link removed' : link.state === 'absent' ? 'No link' : linkLabel(link.edge);
  const assumed = !gone && !certainty(link.edge).certain;
  return <button type="button" tabIndex={tabIndex} aria-expanded={selected} onFocus={onFocus}
    className={`wb-link${assumed ? ' assumed' : ''}${gone ? ' broken' : link.state === 'new' ? ' new' : link.reachable ? '' : ' muted'}${selected ? ' selected' : ''}`}
    aria-label={`${from} to ${to}. ${link.state === 'new' ? 'New link. ' : ''}${label}${gone ? '' : `. ${link.edge.severity}`}${assumed ? `. ${certainty(link.edge).label}` : ''}`}
    onClick={event => onClick(event.currentTarget)}>
    <span className="wb-badge" aria-hidden="true">{link.state === 'new' && <span className="wb-flag">NEW</span>}{gone ? <Unlink size={20} /> : <ArrowRight size={17} />}</span>
    <span className="wb-link-note" aria-hidden="true">{label}</span>
  </button>;
}

/** Explains only the lines that this map really contains. */
export function PathLegend({ links }: { links: PathLink[] }) {
  const drawn = links.filter(link => link.state === 'new' || link.state === 'existing');
  const items: Array<[string, string]> = [];
  if (drawn.some(link => certainty(link.edge).certain)) items.push(['solid', 'Read from the code']);
  if (drawn.some(link => !certainty(link.edge).certain)) items.push(['assumed', 'Possible, not fully checked']);
  if (drawn.some(link => link.state === 'new')) items.push(['new', 'Added by this change']);
  if (links.some(link => link.state === 'removed')) items.push(['gone', 'Removed by this change']);
  return <ul className="wb-legend" aria-label="What the lines mean">{items.map(([kind, label]) => <li key={kind}><i className={kind} aria-hidden="true" />{label}</li>)}</ul>;
}

const STATE_WORDS: Record<PathLink['state'], string> = { new: 'Added by this change', existing: 'Already there', removed: 'Removed by this change', absent: 'Not in this configuration' };

/** The same path as text, for reading aloud, copying and small screens. */
export function PathText({ steps, links }: { steps: PathStep[]; links: PathLink[] }) {
  return <details className="wb-words"><summary>Read this path as text</summary>
    <ol>{links.map((link, index) => <li key={index}>
      <p><strong>{steps[index]!.name}</strong> to <strong>{steps[index + 1]!.name}</strong>: {linkLabel(link.edge)}</p>
      <p className="muted">{STATE_WORDS[link.state]}. {(link.state === 'new' || link.state === 'existing') && `${certainty(link.edge).label}. `}{link.edge.source_file && <>File: <code>{link.edge.source_file}</code></>}</p>
    </li>)}</ol>
  </details>;
}
