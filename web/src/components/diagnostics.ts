import type { Report } from '../api';

export type Diagnostic = Report['diagnostics'][number];

export const CODE_LABEL: Record<string, string> = {
  UNSUPPORTED_RESOURCE: 'Resource types outside coverage',
  UNEXPANDED_MODULE: 'Modules not expanded',
  UNEXPANDED_RESOURCE: 'count / for_each / dynamic not expanded',
  INSTANCE_COUNT_UNRESOLVED: 'Number of copies could not be compared',
  UNRESOLVED_EXPRESSION: 'Values computed at plan time',
  UNRESOLVED_RELATIONSHIP: 'References to unmodeled resources',
  EXTERNAL_POLICY: 'Managed IAM policy content unavailable',
  INVALID_POLICY: 'IAM policy not evaluable',
  IAM_POLICY_EXPRESSION_UNRESOLVED: 'IAM policy not evaluable',
  UNMODELED_SG_HOP: 'Security-group-to-security-group traffic',
  INVALID_VARIABLE_FILE: 'Variable file not read',
  VARIABLE_DEFAULT_ASSUMED: 'Variable values assumed',
  VARIABLE_VALUES_CAN_DIFFER: 'Another file can change the variables or the Terraform version',
  SCRIPT_FILE_NOT_SEEN: 'Script file not seen',
  OPENTOFU_FILE: 'OpenTofu file not read',
  TERRAGRUNT_FILE: 'Terragrunt file not read',
  TERRAFORM_MAY_HAVE_MOVED: 'Parts may have moved from another folder',
  PROVIDER_LOCK_CHANGED: 'Other provider versions',
  PROVIDER_SOURCE_CHANGED: 'New provider or another source',
  ONLY_TF_FILES_READ: 'Only the .tf files were read',
  VARIABLE_VALUES_TAKEN_AS_UNCHANGED: 'Variable values taken as unchanged',
  PROGRAM_NOT_CHECKED: 'New program version, not checked',
  MODULE_VERSION_NOT_FIXED: 'Module version is a range',
  UNREAD_SETTING_CHANGED: 'Settings changed that are not evaluated',
  WEAKER_SETTING: 'A protection setting is weaker',
  OWNER_GRANT_ASSUMED: 'Bucket access taken to be the owner’s',
  INVALID_INGRESS: 'Firewall rule not readable',
  INVALID_ACL: 'Bucket access list not readable',
  INVALID_CONTROL: 'Public access block not readable',
  INVALID_PRINCIPAL: 'Policy: who gets access is not clear',
  INVALID_RESOURCE: 'Plan entry not readable',
  INVALID_ADDRESS: 'Plan entry with a wrong address',
  DUPLICATE_ADDRESS: 'The same resource appears twice',
  AMBIGUOUS_CONTROL: 'More than one policy or access block for one resource',
  UNKNOWN_VALUE: 'Values not known',
  UNKNOWN_PLAN_VALUE: 'Values known only after apply',
  SENSITIVE_PLAN_VALUE: 'Values hidden as sensitive',
  UNRESOLVED_REFERENCE: 'References to missing resources',
  RESOURCE_POLICY_UNRESOLVED: 'Policy: who gets access could not be decided',
  TRUST_POLICY_UNRESOLVED: 'Role trust could not be decided',
  UNSUPPORTED_CONTROL: 'Access settings not evaluated',
  UNSUPPORTED_IAM_SEMANTICS: 'Parts of an IAM policy not evaluated',
  IAM_DENY_NOT_EVALUATED: 'IAM deny rules not evaluated',
  UNSUPPORTED_HCL_JSON: 'Terraform JSON files not read',
  PARTIAL_PLAN_SNAPSHOT: 'The plan does not cover everything',
  GRAPH_TRUNCATED: 'Too many connections to check all',
  PATHS_TRUNCATED: 'Too many paths to list all',
  NOTHING_TO_ANALYZE: 'No resources found',
};
export const CODE_HELP: Record<string, string> = {
  UNSUPPORTED_RESOURCE: 'Checked for direct public access only (other settings and server paths are not checked). An attack path through these types could be missed.',
  UNEXPANDED_MODULE: 'GitHub and the CLI read local modules with up to 50 known instances per call. Use a Terraform plan JSON for remote modules or unresolved count and for_each values.',
  UNEXPANDED_RESOURCE: 'Resources built from loops are not enumerated, so their rules and links are unknown.',
  INSTANCE_COUNT_UNRESOLVED: 'This change may alter how many copies of a resource with data exist, and the number cannot be read from the files. With fewer copies, some are deleted. Check the Terraform plan.',
  UNRESOLVED_EXPRESSION: 'This value uses a variable or function that needs a Terraform plan JSON to check.',
  INVALID_INGRESS: 'The addresses or ports of this rule are not known or not valid. Check the real values or use plan JSON.',
  UNRESOLVED_REFERENCE: 'Points to a resource that is missing from these files.',
  PARTIAL_PLAN_SNAPSHOT: 'This plan file only lists changed resources, so links to unchanged resources could not be checked.',
  UNRESOLVED_RELATIONSHIP: 'A modeled resource links to something outside coverage, so the link cannot be followed.',
  EXTERNAL_POLICY: "Attached policy ARNs are not resolved, so the role's permissions are unknown.",
  INVALID_POLICY: 'The policy document is templated or not literal JSON.',
  IAM_POLICY_EXPRESSION_UNRESOLVED: 'The policy document is templated or not literal JSON.',
  UNMODELED_SG_HOP: 'SG-to-SG ingress is not modeled.',
  OPENTOFU_FILE: 'OpenTofu also reads .tofu files and prefers main.tofu over a main.tf of the same name. Only the .tf files are read here. If you use OpenTofu, look at these files yourself.',
  TERRAGRUNT_FILE: 'Terragrunt gives the variables the inputs of terragrunt.hcl and can run other commands. It is not read here.',
  TERRAFORM_MAY_HAVE_MOVED: 'This folder is new, and Terraform files of another folder changed too. Everything here counts as new, so what a part lost on the way is not shown. Compare it with the old folder yourself.',
  PROVIDER_LOCK_CHANGED: 'The lock file .terraform.lock.hcl installs another version of a provider. A new version can have other defaults. This does not change the decision.',
  PROVIDER_SOURCE_CHANGED: 'The lock file .terraform.lock.hcl installs a provider that was not used before, or one of the same name from another source, or the file could not be compared. A provider runs with your credentials.',
  ONLY_TF_FILES_READ: 'An upload holds only .tf files. Variable files, scripts and other files beside them were not seen.',
  SCRIPT_FILE_NOT_SEEN: 'A startup script or a command reads a file that is not part of what you gave, so a change to it is not seen. If it changed, look at it yourself, or run the check on the repository. Files that the script calls in turn are not followed either.',
  VARIABLE_VALUES_CAN_DIFFER: 'A variable file, a workflow or a script outside your Terraform folder also changed. It can give the variables other values, or choose another Terraform version. Check it, or use plan JSON.',
  VARIABLE_VALUES_TAKEN_AS_UNCHANGED: 'Values that are set outside your files, with a -var flag, TF_VAR_ or a workspace, are not seen here. If this change also alters one of them, use plan JSON.',
  INVALID_VARIABLE_FILE: 'A variable file is not valid, is too large or could not be opened, so the values of the variables are not known.',
  VARIABLE_DEFAULT_ASSUMED: 'The value from your files was used: the default, or what a variable file sets that Terraform loads by itself. A -var flag or another file can set another value, so confirm the real one or use plan JSON.',
  PROGRAM_NOT_CHECKED: 'The network and the permissions stay the same. What the new program does with them is not checked, so review its code as usual.',
  MODULE_VERSION_NOT_FIXED: 'Terraform may load a newer version of this module at any time, also without this change. Write an exact version, such as 5.1.0, to prevent this.',
  WEAKER_SETTING: 'The new value is known and protects less than the one before.',
  UNREAD_SETTING_CHANGED: 'This change alters or removes something that exists and that is not evaluated, such as how data is encrypted, kept or deleted. Check in your files that this is intended.',
  OWNER_GRANT_ASSUMED: 'The bucket gives one account full control, and this change leaves that as it is. A plan does not name the owner, so check the account if someone else may have been given access.',
};
export const UNSUPPORTED_RESOURCE_HELP = CODE_HELP.UNSUPPORTED_RESOURCE!;
const MODULE_MARKER = '(module/indexed address not modeled)';

export function blockingDiagnosticGroups(diagnostics: Diagnostic[]): Array<[string, Diagnostic[]]> {
  const groups = new Map<string, Diagnostic[]>();
  for (const diagnostic of diagnostics) {
    if (diagnostic.blocks_analysis !== true) continue;
    const group = groups.get(diagnostic.code);
    if (group) group.push(diagnostic); else groups.set(diagnostic.code, [diagnostic]);
  }
  return [...groups].sort(([codeA, a], [codeB, b]) => b.length - a.length || codeA.localeCompare(codeB));
}

/** Splits UNSUPPORTED_RESOURCE diagnostics into unique module/indexed addresses and unique resource types. */
export function unsupportedBreakdown(diagnostics: Diagnostic[]) {
  const subject = (message: string) => message.split(': ').at(-1) ?? message;
  const moduleAddresses = [...new Set(diagnostics
    .filter(diagnostic => diagnostic.message.includes(MODULE_MARKER))
    .map(diagnostic => subject(diagnostic.message).replace(/\s+\(module\/indexed address not modeled\)\s*$/, '')))];
  const types = [...new Set(diagnostics
    .filter(diagnostic => !diagnostic.message.includes(MODULE_MARKER))
    .map(diagnostic => subject(diagnostic.message).replace(/\s+\([^)]*\)\s*$/, '')))];
  return { moduleAddresses, types };
}

/** Short `[count, label]` entries for each blocking coverage category. */
export function coverageGapChips(groups: Array<[string, Diagnostic[]]>): Array<[number, string]> {
  return groups.flatMap(([code, diagnostics]): Array<[number, string]> => {
    if (code !== 'UNSUPPORTED_RESOURCE') return [[diagnostics.length, CODE_LABEL[code] ?? code]];
    const { moduleAddresses, types } = unsupportedBreakdown(diagnostics);
    const chips: Array<[number, string]> = [];
    if (moduleAddresses.length) chips.push([moduleAddresses.length, 'Module or indexed resources not modeled']);
    if (types.length) chips.push([types.length, CODE_LABEL.UNSUPPORTED_RESOURCE!]);
    return chips;
  });
}
