import { useState } from 'react';
import type { Edge, Report } from '../api';
import { certainty, nodeLabel } from './pathModel';

function Evidence({ edge, index }: { edge: Edge; index: number }) {
  return <details className="evidence-item">
    <summary><span className="hop-number">{String(index + 1).padStart(2, '0')}</span><span>
      <strong>{edge.relationship}</strong><span className="resource">{edge.source} → {edge.target}</span>
    </span><span className="evidence-severity">{edge.severity}</span></summary>
    <div className="evidence-body"><p>{edge.reason}</p>
      <p className="muted">Source resource: <code>{edge.terraform_resource || 'Modeled relationship'}</code></p>
      {edge.confidence && <p className="muted">{certainty(edge).label} · {edge.category}</p>}
      {edge.source_file && <p>Source file: <code>{edge.source_file}</code></p>}
      <pre><code>{edge.evidence || 'No additional source text supplied by the engine.'}</code></pre>
      {edge.remediation && <p>{edge.remediation}</p>}
    </div>
  </details>;
}

/** Every modeled resource and relationship, on or off the path. */
export function ResourceExplorer({ report }: { report: Report }) {
  const [side, setSide] = useState<'before' | 'after'>('after');
  const [selected, setSelected] = useState('');
  const snapshot = report[side];
  const node = snapshot.graph.nodes.find(item => item.id === selected);
  const edges = node ? snapshot.graph.edges.filter(edge => edge.source === node.id || edge.target === node.id) : snapshot.graph.edges;
  return <div className="resource-explorer">
    <div className="resource-controls">
      <label>Resource<select value={node ? selected : ''} onChange={event => setSelected(event.target.value)}><option value="">All resources</option>
        {snapshot.graph.nodes.map(item => <option value={item.id} key={item.id}>{item.name} · {nodeLabel(item.type)}</option>)}</select></label>
      <div className="segmented" role="group" aria-label="Configuration">
        <button type="button" aria-pressed={side === 'before'} onClick={() => setSide('before')}>Baseline</button>
        <button type="button" aria-pressed={side === 'after'} onClick={() => setSide('after')}>Candidate</button>
      </div>
    </div>
    <p className="snapshot-label">{side === 'before' ? 'Baseline' : 'Candidate'}: <code>{snapshot.label}</code> · {snapshot.risk_level} · {snapshot.graph.nodes.length} resources · {snapshot.graph.edges.length} relationships</p>
    {node && <p className="resource-facts"><strong>{node.name}</strong> <code>{node.id}</code> · engine risk: {node.risk} · {node.sensitive ? 'marked sensitive' : 'not marked sensitive'}</p>}
    {edges.map((edge, index) => <Evidence key={`${edge.source}-${edge.target}`} edge={edge} index={index} />)}
    {!edges.length && <p className="muted">No modeled relationships {node ? 'for this resource' : 'in this snapshot'}.</p>}
  </div>;
}
