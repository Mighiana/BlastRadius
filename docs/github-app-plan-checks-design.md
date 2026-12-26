# Design: plan checks in the GitHub App

Status: proposal, not built. No code, no migration and no production setting
belong to this page. It follows [the App design](github-app-design.md) and
[durable jobs](durable-jobs-design.md).

## Why

The App reads the Terraform files of a pull request. A plan knows more: values
from variables files, modules from a registry, `count` and `for_each`, and what
is really in the state. Today only the CLI and the Action
(`docs/github-action-plan.yml`) read a plan. A customer who uses the App gets
REVIEW where a plan would give a clear answer.

## What exists

| Part | Today |
|---|---|
| CLI | `--plan` reads `terraform show -json` |
| `blastradius.plan_export` | reduces a plan in the customer's runner, so that no secret value leaves it |
| Action | makes the plan (same-repository pull requests only), reduces it, analyses it in the runner |
| Service | an uploaded check accepts `plan`, for a signed-in user |
| App | reads files of base and head through the GitHub API, one check and one comment per pull request; never runs Terraform, holds no cloud credentials |

## What does not change

- The service never runs Terraform and never gets cloud credentials. The plan
  is made in the customer's own runner, as in the Action today.
- Only a reduced plan is accepted. The service runs the reduction again on
  arrival and analyses that result, so a full plan sent by mistake is cut down
  before anything is stored or logged.
- The files check stays as it is and comes first. A plan is an addition.

## The trust rule

The plan is made by code from the pull request, so its author can shape it. It
is data from the contributor, like the files.

**A plan can add findings. It can never remove one.** The answer of the check
is the stricter of the files answer and the plan answer:

| Files | Plan | Check |
|---|---|---|
| BLOCK | anything | BLOCK |
| REVIEW | SAFE | REVIEW |
| REVIEW | BLOCK | BLOCK |
| SAFE | REVIEW or BLOCK | REVIEW or BLOCK |
| SAFE | SAFE | SAFE |

So the second row is the price: a REVIEW that comes only from what files
cannot read stays a REVIEW. Letting a plan answer such a gap is a later stage
with its own rule (see stage 4), because there a forged plan could buy a SAFE.

## How the plan reaches the service: three ways

| | A. Workflow sends it, signed by GitHub | B. App fetches a workflow artifact | C. Stored key per repository |
|---|---|---|---|
| How | the customer's workflow posts the reduced plan with a GitHub Actions OIDC token | the workflow uploads an artifact; the App gets `workflow_run` and downloads it | the workflow posts with a secret from the repository's settings |
| New App permission | none | Actions: read, and a new event; every installed customer must accept it | none |
| Secret to keep | none | none | one per repository, to rotate and to revoke |
| Proof of origin | token signed by GitHub: repository id, pull request, workflow | the artifact belongs to a run of that repository | whoever holds the key |
| Our work | check the token, one endpoint | artifact download (zip, size, expiry), new event | key handling, pages to create and revoke |
| Forks | no (no token for forks) | no (the plan job does not run for forks) | no |

**Recommendation: A.** No new permission, nothing stored at the customer, and
the origin is proven by GitHub. B is the second choice if the owner does not
want a public endpoint for uploads. C adds a secret for no gain.

## Way A in detail

1. The customer's workflow (a third template beside the two in `docs/`) makes
   the plan, reduces it and posts it to `POST /api/github/plan` with the token
   and three fields: repository id, pull request number, head commit.
2. The service checks the token: signature against GitHub's published keys,
   issuer, our audience, expiry, `repository_id`, event `pull_request`, and the
   pull request number from `ref`. To be confirmed with a recorded token in
   stage 1: on `pull_request` events the token's `sha` is the merge commit, not
   the head, so the head commit is the sent field and is compared with the pull
   request's present head through the API.
   So the token does not prove the head commit in the request: a workflow of
   the same pull request could send a plan made for another commit under the
   newest head. This is harmless for the answer, because a plan can only add
   findings and the sent head must be the newest one, so the worst case is a
   stricter answer on the right commit. It is one more reason why a plan may
   not answer a gap of the files before stage 5.
3. It refuses, without analysing: an unknown or disconnected repository, a
   closed pull request, a head that is no longer the newest, a fork, a body
   over the size limit, a second plan for the same head (the first one wins,
   unless the plan is byte for byte the same).
4. It reads the files as today, analyses files and plan, and publishes the same
   check and the same comment with the stricter answer and a line "plan read".
5. Nothing of the plan is stored: only the result, as for every check.

**The race.** The files check and the plan arrive in any order. A files-only
run that finishes late must not replace a result that includes the plan.
Stage 1 solves it without a new column: before publishing, the files-only run
reads the check's own marker for this head and does nothing when it says "plan
read". If that proves too weak, one nullable column on the run row is the
additive alternative (stage 3).

**A missing plan.** Without a setting, no plan means the files answer alone, as
today. With `require_plan: true` in the policy of the base branch, the check
says REVIEW "waiting for the plan" until one arrives. The setting is read from
the base, never from the pull request.

**Limits.** Size: own limit for this endpoint (proposal 5 MiB after
reduction; the general limit is 1 MiB). Resources: the plan's limit of the
workspace's plan. Rate: an own allowance per repository, separate from the API and webhook limits. Quota: files and plan
for one head count as one check.

## Stages, each one off by default

| Stage | Content | Migration | Where it runs |
|---|---|---|---|
| 0 | this page | no | - |
| 1 | endpoint behind `BR_GITHUB_PLAN_CHECKS` (off: 404), token check, stricter-answer rule, marker | no | tests with a fake GitHub and fake keys, disposable PostgreSQL |
| 2 | workflow template and docs; trial in a test repository with a second, test App and a test service | no | not production |
| 3 | only if needed: nullable column for "plan read" | yes, additive, tested up and down | disposable PostgreSQL first |
| 4 | a plan may answer a files gap, under a rule the owner accepts | no | after stages 1 to 3 are in use |

Production is touched only when the owner turns the setting on. Until then
every merged stage is dead code behind the setting, and turning it off again is
the rollback.

## What is tested in stage 1

- Token: wrong signature, issuer, audience, expired, another repository,
  another pull request, an event that is not `pull_request`.
- Head: stale, closed, fork, repository disconnected between upload and
  publication.
- Answer: each row of the table above; a plan never lowers the answer.
- Race: plan first, files first, both at once, the same plan twice, a second
  different plan.
- A full plan with secret values: reduced on arrival, no value in the result,
  the log or the database.
- Setting off: 404, no work, no row.

## Decisions for the owner

- [ ] Way A, B or C
- [ ] `require_plan` in the policy: wanted or not
- [ ] Size limit for a reduced plan
- [ ] Which plans of the catalog (`free`, `pro`, `team`, `enterprise`) may send a plan
- [ ] Stage 4 at all: may a plan ever turn a REVIEW from files into SAFE

## Not part of this design

Running Terraform in the service, cloud credentials at BlastRadius, plans from
forks, Terraform Cloud or Atlantis as a source (possible later through the same
endpoint with another proof of origin), and storing plans.
