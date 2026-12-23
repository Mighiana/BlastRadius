import type { Report } from '../api';

type Path = Report['new_attack_paths'][number];
export type DecisionKind = 'block' | 'safe' | 'review';
export type ChangePair = { file: string; before: string; after: string };

export function decisionKind(decision: string): DecisionKind {
  return decision === 'BLOCK CHANGE' ? 'block' : decision === 'SAFE TO MERGE' ? 'safe' : 'review';
}

/** Pairs removed and added lines of unified diffs; null when the diff is not a small one-to-one edit. */
export function changePairs(changes: Report['responsible_changes'], limit = 4): ChangePair[] | null {
  const pairs: ChangePair[] = [];
  for (const change of changes) {
    const removed: string[] = [];
    const added: string[] = [];
    const closeBlock = () => {
      if (!removed.length && !added.length) return true;
      if (removed.length !== added.length) return false;
      removed.forEach((before, index) => {
        const after = added[index]!;
        if (before || after) pairs.push({ file: change.file, before, after });
      });
      removed.length = 0;
      added.length = 0;
      return true;
    };
    for (const line of change.diff.split('\n')) {
      if (/^(---|\+\+\+) /.test(line)) continue;
      if (!line || line.startsWith(' ') || line.startsWith('@@') || line.startsWith('\\ No newline')) {
        if (!closeBlock()) return null;
        continue;
      }
      if (line.startsWith('-')) removed.push(line.slice(1).trim());
      else if (line.startsWith('+')) added.push(line.slice(1).trim());
    }
    if (!closeBlock()) return null;
  }
  return pairs.length && pairs.length <= limit ? pairs : null;
}

const WORD = /[\w.\-/:*]/;
/** Splits two lines into a shared prefix, the differing token span of each, and a shared suffix. */
export function splitChange(before: string, after: string) {
  const max = Math.min(before.length, after.length);
  let prefix = 0;
  while (prefix < max && before[prefix] === after[prefix]) prefix++;
  while (prefix > 0 && WORD.test(before[prefix - 1]!)) prefix--;
  let suffix = 0;
  while (suffix < max - prefix && before[before.length - 1 - suffix] === after[after.length - 1 - suffix]) suffix++;
  while (suffix > 0 && WORD.test(before[before.length - suffix]!)) suffix--;
  return {
    prefix: before.slice(0, prefix), suffix: before.slice(before.length - suffix),
    before: before.slice(prefix, before.length - suffix), after: after.slice(prefix, after.length - suffix),
  };
}

export function primaryPath(report: Report): Path | undefined {
  return report.new_critical_paths.find(path => path.reaches_sensitive) ?? report.new_critical_paths[0] ?? report.new_attack_paths[0];
}
export function matchedRecommendation(report: Report) {
  const path = primaryPath(report);
  // The fix for a link can belong to a resource that is not a step on the path, such as a bucket ACL.
  const added = new Set(report.new_edges.map(edge => `${edge.source}->${edge.target}`));
  const causes = new Set((path?.edges ?? []).filter(edge => added.has(`${edge.source}->${edge.target}`)).map(edge => edge.terraform_resource));
  const cause = report.remediation.recommendations.find(recommendation => recommendation.resource && causes.has(recommendation.resource));
  if (cause) return cause;
  const targets = new Set([...(path?.nodes ?? []), ...report.newly_exposed, ...report.newly_reachable_sensitive]);
  return report.remediation.recommendations.find(recommendation => recommendation.resource && targets.has(recommendation.resource));
}
export function removedPath(report: Report): Path | undefined {
  return report.removed_critical_paths.find(path => path.reaches_sensitive) ?? report.removed_critical_paths[0] ?? report.removed_attack_paths[0];
}

/** The counts every report carries. Any other finding names one dangerous setting. */
const CORE_FINDINGS = new Set(['New critical attack paths', 'Newly reachable sensitive resources', 'Newly internet-reachable resources', 'Security score delta']);
export type Exposure = { title: string; detail: string; fix: string; severity: string; current: string | undefined };

/** Settings the engine flags on their own, such as a database open to the internet. They need no attack path. */
export function namedExposures(report: Report): Exposure[] {
  return report.findings.filter(finding => finding.delta > 0 && !CORE_FINDINGS.has(finding.label)).map(finding => {
    const split = finding.detail.lastIndexOf(' Fix: ');
    return {
      title: finding.label, severity: finding.severity,
      detail: split < 0 ? finding.detail : finding.detail.slice(0, split),
      fix: split < 0 ? '' : finding.detail.slice(split + ' Fix: '.length),
      current: report.remediation.recommendations.find(item => item.title === finding.label)?.current,
    };
  });
}
