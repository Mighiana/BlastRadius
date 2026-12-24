import { z } from 'zod';

export const checkSchema = z.object({
  id: z.string(), project_id: z.string(), base_label: z.string(), candidate_label: z.string(),
  candidate_ref: z.string().nullable(), input_type: z.string().nullable(), created_at: z.number(),
  status: z.enum(['queued', 'running', 'succeeded', 'failed']), decision: z.string().nullable(),
});
export const overviewSchema = z.object({
  days: z.number(), generated_at: z.number(),
  totals: z.object({
    checks: z.number(), blocked: z.number(), review: z.number(), safe: z.number(), failed: z.number(),
    running: z.number(), paths_added: z.number(), paths_removed: z.number(), verified_fixes: z.number(),
  }),
  project_total: z.number(),
  projects: z.array(z.object({
    id: z.string(), name: z.string(), archived: z.boolean(), repository: z.string().nullable(),
    checks: z.number(), latest: checkSchema.nullable(),
  })),
  recent: z.array(checkSchema),
});
export type Check = z.infer<typeof checkSchema>;
export type OverviewData = z.infer<typeof overviewSchema>;
