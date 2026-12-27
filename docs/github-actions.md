# GitHub Actions onboarding

## First successful check

1. Copy [github-action.yml](github-action.yml) into the Terraform repository as
   `.github/workflows/blastradius.yml` on a reviewed base branch.
2. Keep default analyzer SHA `1b82c993118817c68574513d454d14b2a4cd72ae`.
   A `BLASTRADIUS_REVISION` repository-variable override must be a reviewed full
   40-character SHA with working packaging. Do not use `main`, `latest` or `v1`.
   If you already have the workflow, see [Update the version](#update-the-version).
3. For multiple Terraform roots, set `BLASTRADIUS_TERRAFORM_DIR=infra` as a
   repository variable, or commit `terraform_dir: infra` to the trusted policy.
4. Open a controlled Terraform PR. Review the Actions summary, artifact, check
   conclusion and, when allowed, the updated bot comment.
5. Select the resulting `blast-radius` check from the **BlastRadius** workflow
   in branch protection after its first run.

No AWS credentials, PAT or paid account is required. The Actions token needs
`contents: read`; `pull-requests: write` belongs to the trusted report job.
Fork/Dependabot PRs may receive read-only tokens or require approval.
Keep those restrictions; analysis and gate remain useful without comments.

The original compatibility example remains at
[`examples/github-action/blastradius-pr-check.yml`](../examples/github-action/blastradius-pr-check.yml).
The onboarding copy adds explicit action SHA pins and seven-day artifact
retention; both files pin the same analyzer revision.

## See what it would have said before

[github-replay.yml](github-replay.yml) checks the changes that you already merged. You start it by hand and it
blocks nothing. See [Replay](replay.md#in-github-without-installing-anything).

## Update the version

The workflow never changes its version by itself. Update it in one of two ways:

- In your copy of the workflow, replace the 40 characters behind `BLASTRADIUS_REVISION`
  with the SHA from step 2 above, and commit this to the base branch.
- Or set the repository variable `BLASTRADIUS_REVISION` to that SHA. It counts from the
  next run; no commit is needed.

Then open an ordinary Terraform pull request and read the result. To go back, restore
the old SHA. Nothing else depends on it.

A newer version can ask for a review where the old one said SAFE TO MERGE. Since the
last version (`358baf0`) it also asks when a database, cache or search port opens to
everyone, when an existing server or subnet gets a path to the internet, and when a database
loses backups, encryption or deletion protection. Fewer harmless edits ask for a review.
Copies that are older can also miss sensitive tags from a provider or a typed module input,
`.tfvars` files in Terraform's order, and public access that is split across ranges, in
separate rules, in local modules or behind variable defaults.

## Checking a saved plan

The standard check reads the Terraform files. It reads [local modules](coverage.md#local-modules-in-source-files)
with known instances. Remote modules, unknown variables and resource `count` or
`for_each` can still require review. With
[github-action-plan.yml](github-action-plan.yml) the check also reads a plan and sees what
they create. A plan can add a finding but never remove one; see
[Files and a saved plan together](cli.md#files-and-a-saved-plan-together).

The `plan` job runs the code of the pull request: providers, modules and data sources.
Set it up only if everyone who can push a branch may do that with the role you give it.

1. Create an AWS role for GitHub's OIDC provider. Limit it to this repository and to
   `pull_request` runs, and give it **read-only** access to what the plan reads. Read
   access to the Terraform state includes the secrets in that state.
2. Set the repository variables `BLASTRADIUS_PLAN_ROLE`, `BLASTRADIUS_AWS_REGION` and
   `BLASTRADIUS_TERRAFORM_VERSION` (an exact version that you trust), and
   `BLASTRADIUS_TERRAFORM_DIR` if the files are not in the root.
   If you deploy from another workspace than `default`, set
   `BLASTRADIUS_TERRAFORM_WORKSPACE` too. Otherwise the plan compares with an empty or
   wrong state. Check the spelling: Terraform gives no error for a name that does not exist. The job uses the backend in your files and no extra `-var` or
   `-backend-config` options; if you deploy with such options, add them to the job.
3. Commit `.terraform.lock.hcl`. The job does not accept providers that are not in it.
4. Copy the file to `.github/workflows/blastradius.yml`, instead of the standard one.

HashiCorp reported a break-in at its build system in December 2026 (HCSEC-2026-64).
This is why the job takes no newest version by itself. Read the current bulletin before
you choose a Terraform version or update providers.

* The plan leaves its job only in [reduced form](cli.md#files-and-a-saved-plan-together),
  as an artifact that is kept for one day. Anyone who can read the repository's
  Actions artifacts can read it.
* Pull requests from forks and from Dependabot get no plan. If the plan fails, the files are
  checked alone too. The report says so in both cases.
* **Both REVIEW and BLOCK make the check fail.** This includes a pull request without a
  plan whose files alone leave something open. Read the `decision` output to tell them apart.
* The plan compares with the deployed infrastructure, the file check with the base branch.
  If the base branch is not applied yet, the plan also shows its changes.
* The job does not support Terraform Cloud, private modules or other clouds without your
  own changes.

This workflow is checked with actionlint, and its commands with real Terraform against
a local AWS emulator. It has not run on GitHub yet.

## Trust boundary

The reporting workflow checks out the target's **base SHA**, installs the
reviewed analyzer in a venv, and fetches candidate objects without checking out
candidate files. It runs isolated Python (`-I`) from the runner temporary directory.

Candidate HCL is data. Candidate Python, shell, workflows, Terraform providers,
module downloads and build hooks are not executed in that job.
Fetch/comment tokens are step-scoped; analysis does not export a write token.
PR numbers and SHAs arrive through environment variables, not branch-name shell
interpolation. Do not switch to `pull_request_target` to get write access.

This repository's backend/frontend test jobs **do** execute candidate code,
on ephemeral hosted runners with read-only permissions, no persisted checkout
credentials and no production secrets. Never run these on privileged persistent
self-hosted runners.

Policy comes from the trusted base. Protect workflow/policy changes with review.
SHA pinning does not make compromised dependencies or unreviewed edits safe.

## Reporting

The publisher updates only a comment marked `<!-- blastradius-report -->` and
authored by the GitHub Actions bot. Human look-alike comments are not modified.
It checks the current PR head SHA; per-PR concurrency cancels superseded runs.
GitHub comments do not provide an atomic compare-and-write operation, so the
check reduces stale results but cannot eliminate every last-moment race.

Outputs are `decision`, `security_score_before`, `security_score_after`,
`critical_paths_added`, `sensitive_resources_added`, and `exit_code`.
Unknown counts are blank on errors. Publication is best effort; the final
always-running gate preserves exit 0/1/2. SARIF is an artifact.

The PR comment shows the patch check and a collapsible preview of up to
60 lines and 6,000 characters for verified or partial patches. The owner must
review the full diff in `result.json` before use. Diff context can include
source code. The check does not change the gate or Action outputs.

Reports can expose topology, ARNs and source evidence. Seven-day retention
applies to onboarding artifacts; logs, summaries and PR comments have separate
GitHub access/retention rules. Do not use real secrets in demo PRs.

## Acceptance and troubleshooting

Historical same-repository acceptance is linked in the
[README](../README.md#github-actions). Fork/private repositories still require
hosted acceptance. Live publisher tests need separate approval.

| Symptom | Check |
|---|---|
| Exit 2 | Root selection, missing inputs, policy validity, full Git history |
| No comment | Fork restrictions, permissions, current head SHA; read artifact |
| Pending check | Required-check name and triggers; avoid Terraform-only path filters |
| Install failure | Reviewed full SHA and network; never fall back to candidate code |
| Unexpected pass | Coverage diagnostics, policy, exact base/head SHAs |

## Action pins

Upstream tags and `action.yml` were inspected for these pins:

| Action | Reviewed tag | Commit |
|---|---|---|
| `actions/checkout` | v4.2.2 | `11bd71901bbe5b1630ceea73d27597364c9af683` |
| `actions/setup-python` | v5.6.0 | `a26af69be951a213d495a4c3e4e4022e16d87065` |
| `actions/setup-node` | v4.4.0 | `49933ea5288caeca8642d1e84afbd3f7d6820020` |
| `actions/upload-artifact` | v4.6.2 | `ea165f8d65b6e75b540449e92b4886f43607fa02` |

Review upstream changes before updates. These pins still need future security maintenance.
