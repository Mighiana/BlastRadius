export interface Labels { base: string; candidate: string }

const MAX_LABEL = 120;
const limit = (text: string) => text.length > MAX_LABEL ? `${text.slice(0, MAX_LABEL - 1)}…` : text;
function list(items: string[]) {
  return items.length > 2 ? `${items[0]} and ${items.length - 1} more` : items.join(' and ');
}

/** Each top-level `resource "type" "name"` with its source text. */
function resources(files: Record<string, string>) {
  const found = new Map<string, string>();
  for (const text of Object.values(files)) {
    for (const block of text.split(/^(?=\w)/m)) {
      const header = /^resource\s+"([\w-]+)"\s+"([\w-]+)"/.exec(block);
      if (header) found.set(`${header[1]}.${header[2]}`, block.trim());
    }
  }
  return found;
}

function describe(changes: [string, string][]) {
  const actions = new Set(changes.map(([, action]) => action));
  const [only] = actions;
  return `${list(changes.map(([address]) => address))} ${actions.size === 1 && only ? only : 'changed'}`;
}

/** Names a comparison after what it changes, so saved checks can be told apart. */
export function fileLabels(before: Record<string, string>, after: Record<string, string>): Labels {
  const base = limit(list(Object.keys(before))) || 'baseline';
  if (!Object.keys(before).length || !Object.keys(after).length) return { base, candidate: limit(list(Object.keys(after))) || 'candidate' };
  const old = resources(before), next = resources(after);
  const changes: [string, string][] = [];
  for (const [address, text] of next) {
    if (!old.has(address)) changes.push([address, 'added']);
    else if (old.get(address) !== text) changes.push([address, 'changed']);
  }
  for (const address of old.keys()) if (!next.has(address)) changes.push([address, 'removed']);
  return { base, candidate: limit(changes.length ? describe(changes) : list(Object.keys(after))) };
}

export function planLabels(plan: string): Labels {
  const labels = { base: 'current state', candidate: 'planned change' };
  try {
    const parsed = JSON.parse(plan) as { resource_changes?: { address?: unknown; change?: { actions?: unknown } }[] } | null;
    const changes: [string, string][] = [];
    for (const { address, change } of parsed?.resource_changes ?? []) {
      const actions = Array.isArray(change?.actions) ? change.actions as unknown[] : [];
      if (typeof address !== 'string' || !actions.length || actions.every(a => a === 'no-op' || a === 'read')) continue;
      const only = actions.length === 1 ? actions[0] : '';
      changes.push([address, only === 'create' ? 'added' : only === 'delete' ? 'removed' : 'changed']);
    }
    return changes.length ? { ...labels, candidate: limit(describe(changes)) } : labels;
  } catch { return labels; }
}
