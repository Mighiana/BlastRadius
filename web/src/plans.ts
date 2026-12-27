/** Workspaces store the code. The code `pro` is older than its name. tests/test_plan_names.py compares
 *  these names with the server. */
const names: Record<string, string> = { free: 'Free', pro: 'Starter', team: 'Team', enterprise: 'Enterprise' };

export const planName = (code: string) => names[code] ?? code;
