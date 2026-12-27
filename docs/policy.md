# Trusted workspace policies

Policies change the gate decision, never the attack graph, path search or score.
Only owner/admin can edit; Starter and above support project policy, Team and above support an
organization default. The API rejects unknown fields and unsupported rules:

```json
{
  "version": 1,
  "gate": {
    "block_new_critical_paths": true,
    "block_new_sensitive_exposure": true,
    "block_public_admin_ports": true,
    "strict_coverage": false,
    "review_passes_check": false
  },
  "reviewed_elsewhere": {"services": []},
  "allowed": {"public_https": true},
  "thresholds": {"minimum_security_score": null},
  "trust": {"own_accounts": [], "trusted_accounts": [], "trusted_organizations": []},
  "network": {"block_public_ipv4_prefix": 8, "review_public_ipv4_prefix": 23,
              "block_public_ipv6_prefix": 16, "review_public_ipv6_prefix": 47, "trusted_cidrs": []}
}
```

`review_passes_check` matters only for the check of the GitHub App. When it is true, a
finished analysis with REVIEW gives the check the result `neutral`, which GitHub accepts
where branch protection requires the check. The comment still says REVIEW REQUIRED and names
this rule. These always fail the check: BLOCK, an analysis that could not run (for example when
the monthly limit is reached) and one that found nothing to analyze. The rule belongs to the
App: a `blastradius.yml` file does not accept it, and the command line has `--fail-on-review`.

`trust` is optional. Accounts are quoted 12-digit strings and organizations are
`o-` IDs; wildcards and anything else are rejected. `own_accounts` and
`trusted_accounts` stop an `external_role_trust` or `restricted_role_trust`
finding that names only listed accounts from requiring review, and
`trusted_organizations` does the same for a listed organization. The finding is
still reported, with a "Trusted by policy" note. Public and undecided trust are
never affected.

`reviewed_elsewhere.services` accepts up to 20 lower-case provider prefixes
for services reviewed separately. It defaults to empty and follows the
[repository policy](cli.md#repository-policy). A SAFE result names the
delegated parts and preserves their coverage gaps. Strict coverage still
requires review.

`network` is optional and follows the same rules as in a policy file; see
[repository policy](cli.md#repository-policy). A policy stored before this
section existed loads unchanged and uses the defaults. The policy editor shows
the four prefixes and the trusted ranges, and every analysis result records the
limits in effect as `network_policy`.

Booleans must be actual booleans; minimum score is null or integer 0–100.
These are the actual engine's `load_policy_data` fields. Resource exclusions,
custom severities and arbitrary organization rules are not implemented.
Terraform root is validated project metadata rather than policy input.

Each edit increments the target's stored policy version. At enqueue, the server
chooses an entitled project override, otherwise an entitled organization default,
otherwise the engine's legacy default. It persists an immutable snapshot:
`{source:"project|organization|default",version:integer,rules:object|null}`.
No configured policy means `rules:null` and legacy behavior (critical regressions
block, noncritical exposure requires review). Explicit `{}` uses supported policy
defaults, including standalone public administrative-port blocking.

The worker receives this server-created snapshot separately from analysis input.
Editing policy while a job is queued does not change that job. HCL filenames,
candidate repository policy or Terraform plan data cannot supply a snapshot.
Completed analyses retain theirs across edits and plan changes. After downgrade,
unentitled policies remain stored but do not affect new jobs. No historical
snapshot is invented for pre-migration analyses.
