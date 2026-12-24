import type { Edge, Report, Snapshot } from '../api';
import { decisionKind, primaryPath, removedPath } from './reportModel';

export type Path = Report['new_attack_paths'][number];
export type PathOrigin = 'new' | 'removed' | 'existing' | 'reference';
export type PathChoice = { key: string; path: Path; origin: PathOrigin };
export type LinkState = 'new' | 'existing' | 'removed' | 'absent';
export type PathStep = { id: string; name: string; type: string; sensitive: boolean; reachable: boolean };
export type PathLink = { edge: Edge; state: LinkState; reachable: boolean };

const INTERNET = 'INTERNET';
export const edgeKey = (edge: { source: string; target: string }) => `${edge.source}->${edge.target}`;
const pathKey = (path: Path) => path.nodes.join('->');

/** Every node the snapshot connects to the internet. Matches the engine, which follows all modeled edges. */
export function reachableNodes(snapshot: Snapshot): Set<string> {
  const next = new Map<string, string[]>();
  for (const edge of snapshot.graph.edges) next.set(edge.source, [...(next.get(edge.source) ?? []), edge.target]);
  const seen = new Set([INTERNET]);
  const queue = [INTERNET];
  for (let id = queue.pop(); id !== undefined; id = queue.pop()) {
    for (const target of next.get(id) ?? []) if (!seen.has(target)) { seen.add(target); queue.push(target); }
  }
  return seen;
}

/**
 * Paths worth drawing for this report, the one that explains the decision first.
 * `reference` is a path from another report, used by the demo to show what its baseline does not connect.
 */
export function pathChoices(report: Report, reference?: Path): PathChoice[] {
  const choices = new Map<string, PathChoice>();
  const add = (path: Path | undefined, origin: PathOrigin) => {
    if (path && path.nodes.length > 1 && !choices.has(pathKey(path))) choices.set(pathKey(path), { key: pathKey(path), path, origin });
  };
  if (decisionKind(report.decision) === 'safe') add(removedPath(report), 'removed');
  add(reference, 'reference');
  add(primaryPath(report), 'new');
  report.new_critical_paths.forEach(path => add(path, 'new'));
  report.new_attack_paths.forEach(path => add(path, 'new'));
  [...report.after.attack_paths].sort((a, b) => Number(b.reaches_sensitive) - Number(a.reaches_sensitive)).forEach(path => add(path, 'existing'));
  report.removed_attack_paths.forEach(path => add(path, 'removed'));
  return [...choices.values()];
}

/** The path as it stands in the candidate: which links are new, still there, removed, or were never there. */
export function describePath(report: Report, path: Path): { steps: PathStep[]; links: PathLink[] } {
  const reachable = reachableNodes(report.after);
  const present = new Set(report.after.graph.edges.map(edgeKey));
  const added = new Set(report.new_edges.map(edgeKey));
  const removed = new Set(report.removed_edges.map(edgeKey));
  const nodes = new Map([...report.before.graph.nodes, ...report.after.graph.nodes].map(node => [node.id, node]));
  return {
    steps: path.nodes.map((id, index) => {
      const node = nodes.get(id);
      return { id, name: path.labels[index] ?? node?.name ?? id, type: node?.type ?? id, sensitive: node?.sensitive === true, reachable: reachable.has(id) };
    }),
    links: path.edges.map(edge => {
      const key = edgeKey(edge);
      const state: LinkState = present.has(key) ? (added.has(key) ? 'new' : 'existing') : removed.has(key) ? 'removed' : 'absent';
      return { edge, state, reachable: reachable.has(edge.source) };
    }),
  };
}

const NODE_LABEL: Record<string, string> = {
  INTERNET: 'Entry point', SECURITY_GROUP: 'Security group', EC2: 'EC2 instance',
  IAM_ROLE: 'IAM role', S3_BUCKET: 'S3 bucket', SENSITIVE_DATA: 'Sensitive data',
};
const humanize = (value: string) => value.toLowerCase().replaceAll('_', ' ').replace(/^\w/, letter => letter.toUpperCase());
export const nodeLabel = (type: string) => NODE_LABEL[type] ?? humanize(type);

const EDGE_LABEL: Record<string, string> = {
  PUBLIC_ACCESS: 'Public access', PUBLIC_TRUST: 'Anyone can assume', PROTECTS: 'Attached to', ASSUMES_ROLE: 'Uses role', CAN_ACCESS: 'Can access', CONTAINS: 'Marked sensitive',
};
export function linkLabel(edge: Edge): string {
  if (edge.relationship === 'INGRESS_ALLOWS') {
    const from = edge.metadata?.from_port;
    const to = edge.metadata?.to_port;
    if (typeof from !== 'number' || typeof to !== 'number') return 'Inbound access';
    if (from !== to) return `Ports ${from}–${to}`;
    return `${from === 22 ? 'SSH · ' : from === 3389 ? 'RDP · ' : ''}Port ${from}`;
  }
  return EDGE_LABEL[edge.relationship] ?? humanize(edge.relationship);
}

/**
 * How sure the engine is about a link, in words. Only a `modeled` link is drawn as a solid line.
 * An unknown level is treated as uncertain, so a new engine label can never look like a fact.
 */
export const CERTAINTY = {
  modeled: { certain: true, label: 'Read from the code', detail: 'The Terraform code states this link directly.' },
  conditional: { certain: false, label: 'Depends on a condition', detail: 'This link only works if something else is also true, for example a policy condition or a server that was taken over first.' },
  conservative: { certain: false, label: 'Allowed by the policy, other limits not checked', detail: 'The policy allows this. Other rules in the AWS account could still block it.' },
  unknown: { certain: false, label: 'Certainty not recorded', detail: 'Check this link by hand.' },
};
export function certainty(edge: Edge) {
  const level = edge.confidence as keyof typeof CERTAINTY | undefined;
  return level && Object.hasOwn(CERTAINTY, level) ? CERTAINTY[level] : CERTAINTY.unknown;
}

const NODE_WHAT: Record<string, string> = {
  INTERNET: 'The starting point: anyone on the public internet.',
  SECURITY_GROUP: 'A security group controls which inbound connections are allowed.',
  EC2: 'A virtual server. It has the network access and the permissions attached to it.',
  IAM_ROLE: 'A set of permissions. Whatever uses this role gets those permissions.',
  S3_BUCKET: 'A storage bucket.',
  SENSITIVE_DATA: 'The model uses this step for data your Terraform marks as sensitive.',
};
export const nodeWhat = (type: string) => NODE_WHAT[type] ?? 'A resource in your Terraform configuration.';

const EDGE_WHY: Record<string, string> = {
  INGRESS_ALLOWS: 'Anyone in the allowed range can try to connect.',
  PUBLIC_ACCESS: 'No server or login stands between the internet and this resource.',
  PUBLIC_TRUST: 'The trust policy lets anyone with AWS credentials use this role. No server has to be reached first.',
  PROTECTS: 'The server gets the inbound access that the security group allows.',
  ASSUMES_ROLE: 'Someone who takes over the server may be able to use the permissions of this role.',
  CAN_ACCESS: 'Anyone using the credentials of this role may get the same access.',
  CONTAINS: 'The tag marks a sensitive destination. It does not grant access by itself.',
};
export const linkWhy = (edge: Edge) => EDGE_WHY[edge.relationship] ?? 'This relationship connects two steps of the path.';
