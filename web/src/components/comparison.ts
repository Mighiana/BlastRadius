import type { Job, Report } from '../api';

export type Compared = { fresh: string[]; still: string[]; gone: string[] };
export type Comparison = {
  findings: Compared; paths: Compared; incomplete: boolean; policyChanged: boolean;
};
type Entry = { key: string; text: string };

function split(older: Entry[], newer: Entry[]): Compared {
  const before = new Map(older.map(item => [item.key, item.text]));
  const after = new Map(newer.map(item => [item.key, item.text]));
  return {
    fresh: [...after].filter(([key]) => !before.has(key)).map(([, text]) => text),
    still: [...after].filter(([key]) => before.has(key)).map(([, text]) => text),
    gone: [...before].filter(([key]) => !after.has(key)).map(([, text]) => text),
  };
}
function findings(report: Report): Entry[] {
  return [
    ...(report.new_findings ?? []).map(item => ({ key: JSON.stringify([item.kind, item.resource, item.title]), text: item.title })),
    ...(report.new_public_ingress ?? []).filter(item => item.outcome !== 'note').map(item => ({ key: JSON.stringify(['ingress', item.summary]), text: item.summary })),
  ];
}
function paths(report: Report): Entry[] {
  return report.new_critical_paths.map(path => ({ key: JSON.stringify(path.nodes), text: path.labels.join(' → ') }));
}
/** What two saved checks reported as new. Each check keeps its own starting point. */
export function compareChecks(older: Job, newer: Job): Comparison | null {
  if (!older.result || !newer.result) return null;
  return {
    findings: split(findings(older.result), findings(newer.result)),
    paths: split(paths(older.result), paths(newer.result)),
    incomplete: older.result.analysis_complete === false || newer.result.analysis_complete === false,
    policyChanged: JSON.stringify(older.policy_snapshot?.rules ?? null) !== JSON.stringify(newer.policy_snapshot?.rules ?? null),
  };
}
