import { useEffect, useRef, type KeyboardEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { ArrowLeft, ArrowRight, Route, Unlink, X } from 'lucide-react';
import type { Report } from '../api';
import { certainty, linkLabel, linkWhy, nodeLabel, nodeWhat, type LinkState, type PathLink, type PathStep } from './pathModel';
import { NodeArt, type Selection } from './PathMap';

type Advice = Report['remediation']['recommendations'][number];
const STATE_LABEL: Record<LinkState, string> = { new: 'NEW', existing: 'EXISTING', removed: 'REMOVED', absent: 'NOT PRESENT' };
const EVIDENCE_TITLE: Record<LinkState, string> = {
  new: 'Code evidence', existing: 'Code evidence', removed: 'Code that opened this link before', absent: 'Code that would open this link',
};

function LinkEvidence({ link, withReason }: { link: PathLink; withReason: boolean }) {
  const { edge } = link;
  return <><h3>{EVIDENCE_TITLE[link.state]}</h3>
    <pre><code>{edge.source_file ? `${edge.source_file}\n` : ''}{edge.evidence || 'No additional source text supplied by the engine.'}</code></pre>
    {withReason && <p>{edge.reason}</p>}
    <h3>How sure is this link?</h3><p>{certainty(edge).label}. {certainty(edge).detail}</p>
    {edge.terraform_resource && <p className="wb-small">Set in <code>{edge.terraform_resource}</code></p>}</>;
}

/**
 * Details for one step or link. It sits beside the page when there is room, and is a modal drawer or bottom sheet when there is not.
 * It is rendered on the body so that no parent can clip it or change what "fixed" means.
 */
export function PathInspector({ steps, links, selection, docked, unreachable, advice, action, onSelect, onClose }: {
  steps: PathStep[]; links: PathLink[]; selection: Selection; docked: boolean; unreachable: string; advice: Advice | undefined;
  action?: ReactNode; onSelect: (selection: Selection) => void; onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const body = useRef<HTMLDivElement>(null);
  const close = useRef<HTMLButtonElement>(null);
  const isStep = selection.kind === 'step';
  const position = selection.index * 2 + (isStep ? 0 : 1);
  const last = steps.length * 2 - 2;
  const step = steps[selection.index];
  const link = links[selection.index];
  const incoming = links[selection.index - 1];
  const outgoing = links[selection.index];
  const next = steps[selection.index + 1];

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    if (docked) element.show(); else element.showModal();
    close.current?.focus({ preventScroll: true });
    document.body.classList.add(docked ? 'wb-docked' : 'wb-modal');
    return () => {
      element.close();
      document.body.classList.remove('wb-docked', 'wb-modal');
    };
  }, [docked]);
  useEffect(() => {
    if (!docked) return;
    const onKey = (event: globalThis.KeyboardEvent) => { if (event.key === 'Escape' && !event.defaultPrevented) onClose(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [docked, onClose]);
  useEffect(() => { if (body.current) body.current.scrollTop = 0; }, [position]);
  // On phones the sheet covers most of the page, so keep the selected item in the strip above it.
  const pageScroll = useRef<number | null>(null);
  useEffect(() => {
    if (docked || !window.matchMedia?.('(max-width: 767px)').matches) return;
    pageScroll.current ??= window.scrollY;
    const item = document.querySelector('.wb-path .selected')?.getBoundingClientRect();
    const strip = window.innerHeight - (dialog.current?.offsetHeight ?? 0);
    if (item) window.scrollBy({ top: item.top - Math.max(8, (strip - item.height) / 2), behavior: 'instant' });
  }, [docked, position]);
  useEffect(() => () => {
    if (pageScroll.current !== null) window.scrollTo({ top: pageScroll.current, behavior: 'instant' });
    pageScroll.current = null;
  }, []);

  if (!step || (!isStep && (!link || !next))) return null;
  function move(offset: number) {
    const target = position + offset;
    if (target < 0 || target > last) return;
    onSelect({ kind: target % 2 ? 'link' : 'step', index: Math.floor(target / 2) });
  }
  function onKeyDown(event: KeyboardEvent) {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    move(event.key === 'ArrowLeft' ? -1 : 1);
  }
  const gone = !isStep && (link!.state === 'removed' || link!.state === 'absent');
  const title = isStep ? step.name : `${step.name} → ${next!.name}`;
  const shown = isStep ? (incoming ?? outgoing) : link;
  // Only the link this change opened has a fix for this change. Everything else gets the engine's general advice.
  const change = [shown, ...(isStep ? [outgoing] : [])].find(item => item?.state === 'new');
  const context = isStep ? [nodeLabel(step.type), step.sensitive && step.type !== 'SENSITIVE_DATA' ? 'Sensitive' : '', step.reachable ? '' : unreachable]
    : [gone ? '' : link!.edge.severity, STATE_LABEL[link!.state], linkLabel(link!.edge), !gone && !link!.reachable ? unreachable : ''];
  const status = isStep ? `Step ${selection.index + 1} of ${steps.length}` : `Link ${selection.index + 1} of ${links.length}`;

  return createPortal(<dialog ref={dialog} className="wb-inspector" aria-labelledby="wb-inspector-title" onKeyDown={onKeyDown}
    onCancel={event => { event.preventDefault(); onClose(); }}
    onClick={event => { if (event.target === event.currentTarget && !docked) onClose(); }}>
    <div className="wb-inspector-inner">
      <div className="wb-inspector-bar">
        <button type="button" className="icon-button" aria-label="Previous path item" aria-disabled={position === 0} onClick={() => move(-1)}><ArrowLeft size={20} aria-hidden="true" /></button>
        <button type="button" className="icon-button" aria-label="Next path item" aria-disabled={position === last} onClick={() => move(1)}><ArrowRight size={20} aria-hidden="true" /></button>
        <span>{status}</span>
        <button type="button" ref={close} className="icon-button wb-close" aria-label="Close details" onClick={onClose}><X size={20} aria-hidden="true" /></button>
      </div>
      <div className="wb-inspector-body" ref={body} tabIndex={0} role="region" aria-label="Path details">
        <div className="wb-inspector-title"><span>{isStep ? <NodeArt type={step.type} /> : gone ? <Unlink size={24} aria-hidden="true" /> : <Route size={24} aria-hidden="true" />}</span><h2 id="wb-inspector-title">{title}</h2></div>
        {isStep && step.id !== 'INTERNET' && <code className="wb-address">{step.id}</code>}
        <p className="wb-context">{context.filter(Boolean).join(' · ')}</p>
        {isStep ? <p>{nodeWhat(step.type)}</p>
          : link!.state === 'removed' ? <p>This change removed the link. The other relationships on this path may still exist.</p>
            : link!.state === 'absent' ? <p>This link does not exist in this configuration.</p> : <p>{link!.edge.reason}</p>}
        {shown && !(gone && !isStep) && <><h3>Why it matters</h3><p>{linkWhy((isStep ? outgoing ?? shown : shown).edge)}</p></>}
        {shown && <LinkEvidence link={shown} withReason={isStep || gone} />}
        {change && <><h3>How to fix it</h3>
          {advice ? <><p>{advice.title}</p><pre className="wb-fix"><code>{advice.recommended}</code></pre></> : <p>{change.edge.remediation ?? 'Review this link with your team.'}</p>}</>}
        {!change && shown?.state === 'existing' && shown.edge.remediation && <><h3>What to review</h3><p>{shown.edge.remediation}</p></>}
      </div>
      {!docked && action && <div className="wb-inspector-action" onClick={onClose}>{action}</div>}
      <div className="sr-only" role="status">{`${status}. ${title}. ${context.filter(Boolean).join('. ')}`}</div>
    </div>
  </dialog>, document.body);
}
