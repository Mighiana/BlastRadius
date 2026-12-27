import { z } from 'zod';

const score = z.object({ before: z.number(), after: z.number(), delta: z.number() });
const edge = z.object({
  source: z.string(), target: z.string(), relationship: z.string(), reason: z.string(),
  evidence: z.string(), severity: z.string(), terraform_resource: z.string(),
  metadata: z.record(z.string(), z.unknown()).optional(),
  confidence: z.string().optional(), category: z.string().optional(),
  source_file: z.string().optional(), remediation: z.string().optional(),
});
const node = z.object({
  id: z.string(), name: z.string(), type: z.string(), sensitive: z.boolean(), risk: z.string(),
});
const path = z.object({
  id: z.string(), nodes: z.array(z.string()), labels: z.array(z.string()),
  edges: z.array(edge), severity: z.string(), explanation: z.string(), reaches_sensitive: z.boolean(),
});
const snapshot = z.object({
  label: z.string(), score: z.number(), risk_level: z.string(),
  complete: z.boolean().optional(), paths_truncated: z.boolean().optional(), path_work: z.number().optional(),
  score_breakdown: z.array(z.object({ finding: z.string(), count: z.number(), points: z.number() })),
  exposed_resources: z.array(z.string()), reachable_sensitive: z.array(z.string()),
  attack_paths: z.array(path), graph: z.object({ nodes: z.array(node), edges: z.array(edge) }),
});
export const reportSchema = z.object({
  schema_version: z.literal(1), decision: z.string(), passed: z.boolean(),
  analysis_complete: z.boolean().optional(),
  change_analysis_complete: z.boolean().optional(),
  // The services outside AWS that the policy sends elsewhere, when the answer is SAFE only because of that.
  reviewed_elsewhere: z.array(z.string()).optional(),
  nothing_to_analyze: z.boolean().optional(),
  new_findings: z.array(z.object({ kind: z.string(), severity: z.string(), resource: z.string(), title: z.string() })).optional(),
  new_public_ingress: z.array(z.object({ group: z.string(), outcome: z.string(), summary: z.string() })).optional(),
  // Absent from results saved before the places were named.
  places_to_look: z.array(z.object({ address: z.string(), text: z.string(), source_file: z.string().optional(), provider: z.string().optional(), topic: z.string().optional() })).optional(),
  headline: z.string(), verdict: z.string(), score, before: snapshot, after: snapshot,
  new_attack_paths: z.array(path), removed_attack_paths: z.array(path),
  new_critical_paths: z.array(path), removed_critical_paths: z.array(path),
  newly_exposed: z.array(z.string()), newly_reachable_sensitive: z.array(z.string()),
  new_nodes: z.array(z.string()), removed_nodes: z.array(z.string()),
  new_edges: z.array(edge), removed_edges: z.array(edge),
  findings: z.array(z.object({ label: z.string(), detail: z.string(), delta: z.number(), severity: z.string() })),
  responsible_change: z.string(), responsible_changes: z.array(z.object({ file: z.string(), diff: z.string() })),
  diagnostics: z.array(z.object({
    code: z.string(), severity: z.string(), message: z.string(),
    phase: z.string().optional(), resource: z.string().optional(),
    attribute: z.string().optional(), source_file: z.string().optional(), blocks_analysis: z.boolean().optional(),
  })),
  limitations: z.array(z.string()),
  remediation: z.object({
    recommendations: z.array(z.object({
      title: z.string(), detail: z.string(), current: z.string(), recommended: z.string(),
      severity: z.string(), resource: z.string(),
    })),
    patched_files: z.record(z.string(), z.string()), diff: z.string(), can_autofix: z.boolean(),
    // Absent from results saved before patches were checked.
    verification: z.object({
      status: z.enum(['verified', 'partial', 'unresolved']), decision: z.string().nullable(),
      analysis_complete: z.boolean(), critical_paths_before: z.number(), critical_paths_after: z.number(),
      summary: z.string(),
    }).nullish(),
  }),
  reports: z.object({ markdown: z.string(), sarif: z.record(z.string(), z.unknown()).optional() }),
  demo: z.object({
    scenario_id: z.string(), stage: z.enum(['safe', 'risky', 'remediated']),
    remediation_kind: z.string(), note: z.string(),
  }).optional(),
});
export const limitsSchema = z.object({
  analyses_per_month: z.number(), projects: z.number(), members: z.number(), retention_days: z.number(),
});
export const featuresSchema = z.object({
  advanced_policy: z.boolean(), sarif: z.boolean(), team: z.boolean(), organization_policy: z.boolean(),
  audit: z.boolean(), json: z.boolean(), markdown: z.boolean(), payments: z.literal(false),
  priority_queue: z.boolean(), saml: z.boolean(),
});
export const usageSchema = z.object({
  period: z.string(), analyses: z.number(), plan: z.string(), exports: z.number(),
  projects: z.number(), members: z.number(), pending_invitations: z.number(),
  limits: limitsSchema, features: featuresSchema,
  remaining: z.object({ analyses_per_month: z.number(), projects: z.number(), members: z.number() }).optional(),
  resets_at: z.number().optional(),
});
export const usageHistorySchema = z.object({ months: z.array(z.object({ period: z.string(), analyses: z.number(), exports: z.number() })) });
export const planHistorySchema = z.object({ changes: z.array(z.object({ changed_at: z.number(), before: z.string().nullable(), after: z.string().nullable() })) });
export const roleSchema = z.enum(['owner', 'admin', 'developer', 'viewer']);
const organization = z.object({
  id: z.string(), name: z.string(), role: roleSchema, plan: z.string(), usage: usageSchema,
});
export const sessionSchema = z.object({
  authenticated: z.boolean(),
  capabilities: z.object({ platform_admin: z.boolean() }).optional(),
  user: z.object({ id: z.string(), name: z.string(), email: z.string(), email_verified: z.boolean(), github: z.boolean().optional(), created_at: z.number() }).nullable(),
  organizations: z.array(organization), csrf_token: z.string(),
  auth: z.object({ enabled: z.boolean(), mode: z.enum(['disabled', 'demo', 'oidc']), public_url: z.string().url(), login_url: z.string().nullable(), provider_name: z.string().nullable().optional(), github_login_url: z.string().nullable().optional() }),
  billing: z.object({ enabled: z.literal(false), mode: z.literal('commercial_beta') }),
});
export const projectSchema = z.object({
  id: z.string(), organization_id: z.string(), name: z.string(), created_at: z.number(),
  description: z.string(), repository: z.string(), repository_provider: z.enum(['manual', 'github']),
  default_branch: z.string(), environment: z.string(), terraform_root: z.string(),
  archived_at: z.number().nullable(), updated_at: z.number().nullable(),
});
export const policySchema = z.object({
  version: z.literal(1),
  gate: z.object({ block_new_critical_paths: z.boolean(), block_new_sensitive_exposure: z.boolean(), block_public_admin_ports: z.boolean(), strict_coverage: z.boolean().optional(), review_passes_check: z.boolean().optional() }),
  allowed: z.object({ public_https: z.boolean() }),
  thresholds: z.object({ minimum_security_score: z.number().int().min(0).max(100).nullable() }),
  trust: z.object({
    own_accounts: z.array(z.string()), trusted_accounts: z.array(z.string()), trusted_organizations: z.array(z.string()),
  }).optional(),
  // Absent when no service is named.
  reviewed_elsewhere: z.object({ services: z.array(z.string()) }).optional(),
  // Absent in policies stored before network limits existed; the server then uses the defaults.
  network: z.object({
    block_public_ipv4_prefix: z.number().int().min(8).max(32), review_public_ipv4_prefix: z.number().int().min(8).max(32).nullable(),
    block_public_ipv6_prefix: z.number().int().min(16).max(128), review_public_ipv6_prefix: z.number().int().min(16).max(128).nullable(),
    trusted_cidrs: z.array(z.string()),
  }).optional(),
});
export const policySnapshotSchema = z.object({
  source: z.string(), version: z.number(), rules: policySchema.nullable(),
});
export const policyResponseSchema = z.object({
  policy: policySchema.nullable(), version: z.number(), effective: policySnapshotSchema.optional(),
});
export const jobSchema = z.object({
  id: z.string(), project_id: z.string(), organization_id: z.string(),
  base_label: z.string(), candidate_label: z.string(), created_at: z.number(),
  started_at: z.number().nullable(), completed_at: z.number().nullable(),
  status: z.enum(['queued', 'running', 'succeeded', 'failed']), error: z.string().nullable(),
  error_location: z.object({ snapshot: z.string(), line: z.number(), file: z.string(), reason: z.string().optional() }).nullable().optional(),
  input_type: z.enum(['hcl', 'plan', 'github']).nullable(),
  base_ref: z.string().nullable(), candidate_ref: z.string().nullable(),
  base_sha: z.string().nullable(), candidate_sha: z.string().nullable(),
  decision: z.string().nullable(), policy_snapshot: policySnapshotSchema.nullable(),
  result: reportSchema.nullable().optional(),
  summary: z.object({ decision: z.string(), score, verdict: z.string() }).optional(),
});
export const scenariosSchema = z.object({
  scenarios: z.array(z.object({
    id: z.string(), title: z.string(), root_cause: z.string(), change: z.string(), stages: z.array(z.string()),
  })),
});
export const demoFilesSchema = z.object({
  scenario_id: z.string(), title: z.string(),
  before_files: z.record(z.string(), z.string()), after_files: z.record(z.string(), z.string()),
});
export const plansSchema = z.object({
  payments_enabled: z.literal(false), mode: z.literal('commercial_beta'),
  plans: z.array(z.object({
    code: z.string(), name: z.string(), monthly_price_usd: z.number().nullable(), yearly_price_usd: z.number().nullable(), price_status: z.string(),
    assignment: z.enum(['signup', 'operator_beta']), limits: limitsSchema, features: featuresSchema, configurable: z.boolean(),
  })),
});
export const projectsSchema = z.object({ projects: z.array(projectSchema) });
export const historySchema = z.object({ analyses: z.array(jobSchema), total: z.number(), limit: z.number(), offset: z.number() });
export const sessionsSchema = z.object({ sessions: z.array(z.object({
  id: z.string(), created_at: z.number().nullable(), expires_at: z.number(), current: z.boolean(),
})) });
export const membersSchema = z.object({ members: z.array(z.object({
  user_id: z.string(), name: z.string(), email: z.string(), role: roleSchema,
})) });
const invitationSchema = z.object({
  id: z.string(), organization_id: z.string(), email: z.string(), role: roleSchema,
  created_at: z.number(), expires_at: z.number(), revoked_at: z.number().nullable(), accepted_at: z.number().nullable(),
});
export const invitationsSchema = z.object({ invitations: z.array(invitationSchema) });
export const createdInvitationSchema = invitationSchema.extend({ invitation_url: z.string().url(), delivery: z.literal('manual') });
export const acceptedInvitationSchema = z.object({ organization_id: z.string(), role: roleSchema });
export const auditSchema = z.object({ events: z.array(z.object({
  id: z.string(), actor: z.string().nullable(), action: z.string(), target_id: z.string().nullable(),
  details: z.record(z.string(), z.unknown()), created_at: z.number(),
})) });
export const githubConfigSchema = z.object({
  configured: z.boolean(), available: z.boolean(), mode: z.enum(['operator_registration', 'self_service']), self_service: z.boolean(),
  app_slug: z.string().nullable(), installation_url: z.string().nullable(), reason: z.string(),
  permissions: z.record(z.string(), z.string()),
});
export const githubStartSchema = z.object({ authorize_url: z.string() });
export const githubChoicesSchema = z.object({
  verified: z.boolean(), github_login: z.string().nullable(), refused: z.array(z.string()), unconfirmed: z.array(z.string()).default([]),
  accounts: z.array(z.object({
    installation_id: z.number().int(), account_login: z.string(),
    state: z.enum(['ready', 'connected', 'other_workspace', 'suspended', 'permissions_missing']),
  })),
});
export const installationsSchema = z.object({ installations: z.array(z.object({
  id: z.number().int(), account_id: z.number().int(), account_login: z.string(), status: z.string(), verified_at: z.number(),
})) });
export const githubProjectSchema = z.object({
  connection: z.object({
    id: z.string(), installation_id: z.number().int(), repository_id: z.number().int(),
    full_name: z.string(), status: z.enum(['active', 'revoked', 'disconnected']), created_at: z.number(),
  }).nullable(),
  latest_run: z.object({
    id: z.string(), analysis_id: z.string().nullable(), pull_number: z.number().int(),
    base_sha: z.string(), head_sha: z.string(), base_ref: z.string(), head_ref: z.string(),
    head_repository_id: z.number().int(), status: z.string(), error: z.string().nullable(), check_id: z.number().int().nullable(),
  }).nullable(),
});
export const repositoriesSchema = z.object({
  repositories: z.array(z.object({
    id: z.number().int().positive(), full_name: z.string(), owner: z.string(), name: z.string(), private: z.boolean(),
    connected_project: z.object({ id: z.string(), name: z.string(), active: z.boolean() }).nullable(), in_use: z.boolean(),
  })),
  total: z.number().int(), available: z.number().int(), page: z.number().int(), per_page: z.number().int(),
  truncated: z.boolean(), fetched_at: z.number(),
});
export const githubHealthSchema = z.object({ state: z.string(), checked_at: z.number() });
export type ListedRepository = z.infer<typeof repositoriesSchema>['repositories'][number];
export type Installation = z.infer<typeof installationsSchema>['installations'][number];
export type Report = z.infer<typeof reportSchema>;
export type Snapshot = z.infer<typeof snapshot>;
export type Edge = z.infer<typeof edge>;
export type Session = z.infer<typeof sessionSchema>;
export type Organization = z.infer<typeof organization>;
export type Job = z.infer<typeof jobSchema>;
export type Project = z.infer<typeof projectSchema>;
export type Policy = z.infer<typeof policySchema>;
export type Role = z.infer<typeof roleSchema>;
export function canManage(role?: Role) { return role === 'owner' || role === 'admin'; }
export function canAnalyze(role?: Role) { return canManage(role) || role === 'developer'; }
export function signInLabel(auth: Session['auth']) {
  return `Sign in with ${auth.provider_name ?? 'your identity provider'}`;
}
export type Stage = 'safe' | 'risky' | 'remediated';
export type AnalysisInput = {
  project_id: string; base_label: string; candidate_label: string;
} & ({ before_files: Record<string, string>; after_files: Record<string, string> } | { plan: Record<string, unknown> });

const errorMessages: Record<string, string> = {
  analysis_quota_exceeded: 'This workspace has used all changes of its plan for this month. The count resets on the first day of next month (UTC); see Usage and plans.',
  projects_quota_exceeded: 'This workspace has reached the project limit of its plan. Archive or delete a project, or see Usage and plans.',
  members_quota_exceeded: 'This workspace has no free seat. Members and pending invitations share the seat limit: revoke an unused invitation, remove a member, or see Usage and plans.',
  platform_admin_required: 'Platform operator access is required. Workspace roles do not grant this access.',
  submission_storage_full: 'Submissions are temporarily unavailable. Contact your deployment operator through your established channel.',
  replay_running: 'Merged changes are being checked for somebody else right now. Try again in a few minutes.',
  replay_too_soon: 'The last merged changes were checked less than an hour ago. Try again later.',
  analysis_not_terminal: 'Wait for this analysis to finish before sending feedback.',
  feedback_expired: 'This feedback has expired and cannot be edited.',
  body_too_large: 'Upload is too large (limit: 1 MB total, 60 files per side). Remove extra files or use the CLI.',
  invalid_request: 'Check the input format, filenames and required fields.',
  csrf_required: 'Your session changed. Refresh your session, then try again.',
  invalid_origin: 'This address does not match the server’s trusted origin. Ask the operator to set BR_PUBLIC_URL to this site’s exact origin, including scheme and port, then restart the service.',
  insufficient_role: 'Your workspace role does not allow this action. Ask a workspace owner for access.',
  organization_limit_exceeded: 'You already own the maximum of five workspaces. Use an existing workspace.',
  invitation_needs_verified_email: 'An account that signs in with GitHub has no verified email, so it cannot accept an invitation. Sign out, sign in with Google or the other sign-in of this site using the email the invitation was sent to, then open the invitation link again.',
  invitation_unavailable: 'This invitation is unavailable. Sign in with the verified email it was sent to, or ask a workspace manager for a new link.',
  last_owner: 'The last owner cannot be removed or demoted. Promote another member first.',
  sarif_not_entitled: 'SARIF export of a saved report needs the Starter, Team or Enterprise plan. Public demo exports remain available.',
  advanced_policy_not_entitled: 'Your own rules for a project need the Starter, Team or Enterprise plan.',
  organization_policy_not_entitled: 'Your own rules for a workspace need the Team or Enterprise plan.',
  team_not_entitled: 'Invitations and role changes are not part of the plan of this workspace.',
  audit_not_entitled: 'The activity log needs the Team or Enterprise plan.',
  project_archived: 'Restore this project before starting a new analysis.',
  github_not_configured: 'The operator has not configured GitHub App credentials. Uploads and public demos remain available.',
  github_connection_unavailable: 'This connection is unavailable. Check installation status and restore archived projects first.',
  github_repository_unavailable: 'The GitHub App can no longer reach this repository. On GitHub, check that the repository still exists and is selected in the App installation, then refresh the list.',
  github_rate_limited: 'GitHub is limiting requests right now. Nothing was changed. Wait a minute, then try again.',
  github_unavailable: 'GitHub did not answer in time. Nothing was changed. Try again in a moment.',
  github_installation_unavailable: 'GitHub no longer lets the App read this installation. Check on GitHub that the App is still installed and not suspended, then refresh.',
  github_installation_inactive: 'This installation is suspended or was removed on GitHub. Install or unsuspend the App. Then choose “Connect GitHub” on the GitHub page, or, if that button is missing, ask the operator to verify it again.',
  github_self_service_disabled: 'Connecting GitHub yourself is switched off here. Ask the operator to connect your account.',
  github_connect_limit: 'Too many attempts from this workspace. Try again in an hour.',
  github_proof_expired: 'Your GitHub sign-in is no longer valid here. Choose “Connect GitHub” again.',
  github_installation_other_workspace: 'This GitHub account is already connected to another workspace. Only the operator can move it.',
  github_project_already_connected: 'This project is already connected. Disconnect it before choosing another repository.',
  github_project_has_results: 'This project already holds pull request results from its previous repository. Reconnect that repository, or create a new project for a different one.',
  github_repository_already_connected: 'This repository belongs to another project, also when that project is disconnected. Open that project and connect the repository there, or choose a different repository here.',
  github_no_terraform: 'There is no .tf file in the folder of this project. If your Terraform files are in another folder, change “Terraform root” in the project settings, then push a new commit.',
  github_terraform_moved: 'The target branch has no .tf file in the folder of this project, and the change also changes or removes Terraform files in another place. Parts may have moved, so a comparison with an empty folder could miss what gets weaker. Add the new folder in a pull request of its own, or check a saved plan by upload or with the GitHub Action.',
  github_unsupported_terraform: 'The folder, or a local module it calls, contains a .tf.json file, a .tf file with an unusual name, or one that is stored with Git LFS. These cannot be read from GitHub. Change that file, or check a saved plan by upload or with the GitHub Action.',
  github_blob_invalid: 'A .tf file of this project is not plain UTF-8 text. Save it as UTF-8 and push again.',
  github_unsupported_tree: 'The folder, or something in it that ends in .tf, is a symbolic link or a Git submodule, which is not followed. Use normal files there, or check a saved plan by upload or with the GitHub Action.',
  github_unsafe_tree: 'A file or folder name in the repository has a form that is not accepted, for example a backslash. Rename it and push again.',
  github_source_limit: 'There are too many files in the folder of this project, or they are too large, for a check from GitHub. Choose a smaller folder in the project settings, or use the GitHub Action.',
  github_response_limit: 'The repository has a file or a list of files that is too large to read from GitHub. Use the GitHub Action instead.',
  github_tree_incomplete: 'GitHub did not give the complete list of files, which happens in very large repositories. Push a new commit to try again, or use the GitHub Action.',
  github_budget_exceeded: 'Reading the files from GitHub took too long or needed too many requests. Push a new commit to try again. If it happens again, choose a smaller folder in the project settings, or use the GitHub Action.',
  github_access_denied: 'GitHub refused access to this repository. On GitHub, check that the App is installed, not suspended, and that this repository is selected. Then push a new commit.',
  github_token_invalid: 'GitHub refused access to this repository. On GitHub, check that the App is installed, not suspended, and that this repository is selected. Then push a new commit.',
  github_response_invalid: 'GitHub did not answer as expected. Push a new commit in a few minutes to try again.',
  github_analysis_failed: 'The check could not be finished. Push a new commit to try again.',
  github_stale_head: 'A newer commit was pushed while this one was checked. The newer commit gets its own check.',
  github_connection_revoked: 'The repository was disconnected during this check, or the App was suspended or removed on GitHub.',
  github_sign_in_disabled: 'Signing in with GitHub is switched off here. Use the other sign-in.',
  already_approved: 'You have already approved this change with another reason. The first reason stays.',
  approval_limit_reached: 'This result already has 20 approvals. More are not saved.',
  nothing_to_approve: 'This result needs no approval.',
  analysis_not_finished: 'This check is not finished yet.',
  not_found: 'This item is unavailable or you no longer have access.',
  member_limit_reached: 'All seats of this workspace are taken. Ask an owner to free a seat.',
  analysis_timeout: 'The analysis exceeded its time limit. Try a smaller Terraform scope.',
  resource_limit_exceeded: 'The input exceeds the resource limit. Split it into smaller scopes.',
  invalid_analysis_input: 'The engine could not analyze this input. Check your HCL or Terraform plan.',
  server_restarted: 'The service restarted during this check. The check was not counted. Submit it again.',
  analysis_failed: 'Analysis failed. Review the input and try again.',
  worker_failed: 'The analysis worker stopped. Try again with a smaller input.',
  invalid_worker_result: 'The analysis returned an invalid result. Submit a new analysis.',
  dispatch_failed: 'The analysis could not start. The check was not counted. Submit it again.',
  service_lease_lost: 'We are updating the service. Try again in a minute.',
  service_starting: 'We are updating the service. Try again in a minute.',
  analysis_persistence_failed: 'Analysis incomplete: the service could not save an outcome. Ask the operator to restore database access and restart the service, then submit a new analysis.',
  result_too_large: 'The result is too large. Try a smaller Terraform scope.',
};
export const jobStatus: Record<Job['status'], string> = {
  queued: 'Queued', running: 'Running', succeeded: 'Analysis completed', failed: 'Analysis failed',
};
// The same codes as above, for a check of a pull request in place of a click on this website.
const unfinishedChecks: Record<string, string> = {
  github_rate_limited: 'This change was not checked, because GitHub limits how many requests it answers. Push a new commit in an hour to try again.',
  github_unavailable: 'This change was not checked, because GitHub did not answer in time. Push a new commit in a few minutes to try again.',
};
export function jobError(code: string | null, location?: Job['error_location']) {
  if (location) {
    const side = location.snapshot === 'baseline' ? 'Before' : location.snapshot === 'candidate' ? 'After' : location.snapshot.replace(/^\w/, letter => letter.toUpperCase());
    const problem = location.reason === 'open' ? `has a syntax error at line ${location.line}: the block has no opening {.`
      : location.reason === 'end' ? `ends too early, at line ${location.line}: a closing } or quote is missing.`
        : `has a syntax error near line ${location.line}. Look for a missing bracket, quote or value there or just above.`;
    return `${side} file ${location.file} ${problem} Fix it, then run a new check.`;
  }
  return (code && (unfinishedChecks[code] ?? errorMessages[code])) || 'The analysis could not be completed. Please try again.';
}
export class ApiError extends Error {
  constructor(public status: number, public code: string, public requestId: string | null) {
    const fallback: Record<number, string> = {
      401: 'Your session has expired. Sign in again.',
      403: 'This action is not permitted for your role or session.',
      404: 'This item is unavailable or you no longer have access.',
      402: 'This is not available on the workspace\'s current plan or its limit is reached. Check usage and plans.',
      409: 'This action is not available in the current state.',
      413: 'The upload is too large. Keep everything together below 1 MB, with 60 files or fewer on each side.',
      422: 'Check the input format and required fields.',
      429: 'Too many requests or the analysis queue is full. Wait a moment, then retry.',
      502: 'The provider is unavailable. Please try again later.',
      503: 'This service is not configured or is temporarily unavailable.',
    };
    super(errorMessages[code] || fallback[status] || 'The service could not complete this request.');
  }
}
let csrfToken = '';
export function setCsrf(token: string) { csrfToken = token; }

// While a new version takes over, the service refuses every request for some seconds.
const UPDATE_WAIT_MS = 90_000;
const UPDATE_RETRY_MS = 1500;
const UPDATE_RETRY_MAX_MS = 5000;
let waiting = 0;
function setWaiting(change: 1 | -1) {
  waiting += change;
  window.dispatchEvent(new CustomEvent('br:updating', { detail: waiting > 0 }));
}
/** Whether this answer only means "not yet", and sending the same request again cannot do something twice. */
function comesBack(error: unknown, url: string, options: RequestInit) {
  if (!(error instanceof ApiError)) return false;
  if (error.code === 'service_starting') return true;
  const reads = (!options.method || options.method === 'GET') && !url.includes('/report?');   // each download counts
  return reads && (error.code === 'service_lease_lost' || error.code === '' && [502, 503, 504].includes(error.status));
}
function pause(ms: number, signal?: AbortSignal | null) {
  return new Promise<void>((resolve, reject) => {
    const stop = () => { clearTimeout(timer); reject(new DOMException('Aborted', 'AbortError')); };
    if (signal?.aborted) { reject(new DOMException('Aborted', 'AbortError')); return; }
    const timer = setTimeout(() => { signal?.removeEventListener('abort', stop); resolve(); }, ms);
    signal?.addEventListener('abort', stop, { once: true });
  });
}
async function response(url: string, options: RequestInit = {}) {
  try { return await send(url, options); }
  catch (error) { if (!comesBack(error, url, options)) throw error; }
  const until = Date.now() + UPDATE_WAIT_MS;
  const person = csrfToken;
  let delay = UPDATE_RETRY_MS;
  setWaiting(1);
  try {
    for (;;) {
      await pause(delay, options.signal);
      delay = Math.min(delay * 1.4, UPDATE_RETRY_MAX_MS);
      // Somebody signed out or in while this waited: a change must not go out in the name of another person.
      if (options.method && options.method !== 'GET' && csrfToken !== person) throw new ApiError(503, 'service_starting', null);
      try { return await send(url, options); }
      catch (error) { if (!comesBack(error, url, options) || Date.now() >= until) throw error; }
    }
  } finally { setWaiting(-1); }
}
async function send(url: string, options: RequestInit) {
  const headers = new Headers(options.headers);
  if (options.body) headers.set('Content-Type', 'application/json');
  if (options.method && options.method !== 'GET') headers.set('X-CSRF-Token', csrfToken);
  let res: Response;
  try {
    res = await fetch(url, { ...options, headers, credentials: 'same-origin', cache: 'no-store' });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new Error('Cannot reach the API. Check your connection and that the service is running.');
  }
  if (!res.ok) {
    const body: unknown = await res.json().catch(() => null);
    const parsed = z.object({ detail: z.string() }).safeParse(body);
    const code = parsed.success ? parsed.data.detail : '';
    if (res.status === 401 || code === 'csrf_required') {
      window.dispatchEvent(new CustomEvent('br:session-refresh', { detail: res.status === 401 }));
    }
    throw new ApiError(res.status, code, res.headers.get('X-Request-ID'));
  }
  return res;
}
export async function request<T>(url: string, schema: z.ZodType<T>, options?: RequestInit): Promise<T> {
  const res = await response(url, options);
  const body: unknown = await res.json().catch(() => null);
  const parsed = schema.safeParse(body);
  if (!parsed.success) throw new Error('The API response is incompatible with this app. Please refresh or contact the operator.');
  return parsed.data;
}
export async function mutate(url: string, method: 'POST' | 'DELETE' | 'PATCH' | 'PUT', body?: unknown) {
  await response(url, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
}
export function download(content: BlobPart, filename: string, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const anchor = document.createElement('a');
  anchor.href = url; anchor.download = filename; anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export async function exportReport(id: string, format: 'json' | 'markdown' | 'sarif', name: string) {
  const res = await response(`/api/analyses/${encodeURIComponent(id)}/report?format=${format}`);
  download(await res.blob(), `${name}.${format === 'markdown' ? 'md' : format}`);
}
const APPROVALS_PER_REQUEST = 1000;
/** All approvals of a workspace, oldest first, in one file. */
export async function exportApprovals(organizationId: string, format: 'csv' | 'json') {
  const parts: string[] = [];
  const records: unknown[] = [];
  // Each part starts after the last approval of the one before, so none comes twice when somebody adds one now.
  for (let after: string | null = ''; after !== null;) {
    const res: Response = await response(`/api/organizations/${encodeURIComponent(organizationId)}/approvals?format=${format}&limit=${APPROVALS_PER_REQUEST}${after && `&after=${encodeURIComponent(after)}`}`);
    if (format === 'json') records.push(...z.object({ approvals: z.array(z.unknown()) }).parse(await res.json()).approvals);
    else {
      const text = (await res.text()).replace(/^\uFEFF/, '');
      parts.push(after ? text.slice(text.indexOf('\n') + 1) : text);   // the column names only once
    }
    after = res.headers.get('X-Next-After');
  }
  if (format === 'json') download(JSON.stringify({ approvals: records, total: records.length }, null, 2), 'approvals.json');
  else download('\uFEFF' + parts.join(''), 'approvals.csv', 'text/csv');   // the mark tells a spreadsheet that this is UTF-8
}
export function safeGitHubUrl(value: string) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.hostname !== 'github.com' || url.port || url.username || url.password) {
    throw new Error('The GitHub link was rejected. Please contact the operator.');
  }
  return url.href;
}
