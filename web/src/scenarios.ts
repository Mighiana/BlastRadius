import { z } from 'zod';
import { useResource } from './hooks';

/** The public examples. `decision` is the engine's answer, or null while the service is still computing it. */
const catalogSchema = z.object({
  scenarios: z.array(z.object({
    id: z.string(), title: z.string(), root_cause: z.string(), change: z.string(), stages: z.array(z.string()),
    limit: z.string().optional(), decision: z.string().nullish(), headline: z.string().nullish(),
  })),
});
export type Scenario = z.infer<typeof catalogSchema>['scenarios'][number];
const FIRST = 'public_ssh';
const ORDER = [FIRST, 'public_bucket', 'role_trust', 'kms_key', 'broad_iam', 'public_database', 'unknown_range', 'instance_size'];
const rank = (id: string) => { const index = ORDER.indexOf(id); return index < 0 ? ORDER.length : index; };

export function useScenarios() {
  const catalog = useResource('/api/demo/scenarios', catalogSchema);
  return { ...catalog, scenarios: [...(catalog.data?.scenarios ?? [])].sort((a, b) => rank(a.id) - rank(b.id)) };
}
export const demoLink = (id: string) => (id === FIRST ? '/demo' : `/demo?example=${encodeURIComponent(id)}`);
export const shownChange = (change: string) => change.replace(' -> ', ' → ');
