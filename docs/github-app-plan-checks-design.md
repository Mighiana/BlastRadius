# Design: plan checks in the GitHub App

Status: proposal, not built. No code, no migration and no production setting
belong to this page. It follows [the App design](github-app-design.md) and
[durable jobs](durable-jobs-design.md).

## Why

The App reads the Terraform files of a pull request. A plan knows more: values
from variables files, modules from a registry, `count` and `for_each`, and what
is really in the state. Today a plan is read by the CLI, by the Action
(`docs/github-action-plan.yml`) and by an uploaded check of a signed-in user.
The App does not read one: its check on a pull request comes from the files
alone, and a customer gets REVIEW there where a plan would give a clear answer.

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
with its own rule (see stage 3), because there a forged plan could buy a SAFE.

## How the plan reaches the service: three ways

| | A. Workflow sends it, signed by GitHub | B. App fetches a workflow artifact | C. Stored key per repository |
|---|---|---|---|
| How | the customer's workflow posts the reduced plan with a GitHub Actions OIDC token | the workflow uploads an artifact; the App gets `workflow_run` and downloads it | the workflow posts with a secret from the repository's settings |
| New App permission | none with the merge-commit proof; Actions: read with the run fallback (see point 2) | Actions: read, and a new event; every installed customer must accept it | none |
| Secret to keep | none | none | one per repository, to rotate and to revoke |
| Proof of origin | token signed by GitHub: repository id, pull request, workflow | the artifact belongs to a run of that repository | whoever holds the key |
| Our work | check the token, one endpoint | artifact download (zip, size, expiry), new event | key handling, pages to create and revoke |
| Forks | no (no token for forks) | no (the plan job does not run for forks) | no |

**Recommendation: A.** Nothing stored at the customer, and the origin is
proven by GitHub. It needs no new permission only if the merge-commit proof of
point 2 works. If the run fallback is needed, the App must get "Actions: read"
to ask for a run of a private repository, every installed customer must accept
that, and A loses this advantage over B. B is the second choice if the owner does not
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
   The sent head alone proves nothing: an old workflow run of the same pull
   request could send its plan under the newest head. So the service also asks
   GitHub for the commit in the token's `sha` and accepts the plan only when
   that commit is the test merge of this pull request with the sent head as its
   second parent. A run that was started for an older head has another merge
   commit and is refused before anything is counted. If the recorded token
   shows that `sha` cannot be used this way, the check falls back to the run:
   `run_id` from the token, asked from GitHub, must have this head as
   `head_sha`. Reading the merge commit uses "Contents: read", which the App
   has. Reading a run of a private repository needs "Actions: read", which
   the App does not have today. One of the two must hold before stage 1 is merged; this is an
   open point, not a settled one.
3. It refuses, without analysing: an unknown or disconnected repository, a
   closed pull request, a head that is no longer the newest, a fork, a body
   over the size limit, more different plans for one head than the allowance
   (proposal: 10; only plans that passed the token and head checks are
   counted, and the same plan counts once however often and under whatever
   identity it is sent). A plan that is byte for byte the same as one already
   judged for this head under the present identity (compared by a stored
   SHA-256, not by the plan; "identity" is defined below) answers 200 and does
   nothing. The same plan under another identity is analysed again. A
   different plan for the same head is not refused: see "More than
   one plan" below.
4. It reads the files as today, analyses files and plan, and publishes the same
   check and the same comment with the stricter answer and a line "plan read".
5. Nothing of the plan is stored: only the result, as for every check, and
   the plan's SHA-256.

**The race.** The files check and the plan arrive in any order. A files-only
run that finishes late must not replace a result that includes the plan.
Reading the check's own marker before publishing does not solve it, because
reading and publishing are two steps: the files run reads "no plan", the plan
run publishes BLOCK, the files run publishes SAFE over it. So the decision is
made in the database, not at GitHub.

**One row per head.** A run row cannot carry this. Its id is made from the
connection, the pull request with base and head, the project folder, the
policy and the version (`github_service.py`), so one head has a new run row
whenever the base branch moves, the policy changes or a new version is
deployed, and two of them can be at work at once. The lock and the plan
answers therefore live in a new table with one row per connection, pull
request and head commit:

| Stored on the head row | Meaning |
|---|---|
| the SHA-256 of each plan accepted for this head | at most the allowance of different plans; nothing of the plan itself |
| for each of them, its answer under each identity it was judged under | an answer counts only under the present identity (next paragraph) |

The strictest plan answer is not stored. It is worked out at publication from
the answers of the present identity, and is empty while there is none.

**Which answers count: the present identity, never the time.** A run and a
plan answer are each judged under an identity: the base commit of the pull
request, the policy read from that base, and the version of the service. These
are the parts of the run id today, without the head, which the row already
has. The present identity is worked out at publication, under the lock, from
what GitHub says about the pull request at that moment and from the running
version. It is not taken from the run that publishes.

- **The files answer is not stored on the head row.** It belongs to the run.
  The run that counts is the one whose identity is the present identity. There
  is at most one, because the identity is part of its id. When it finished,
  and whether another run finished after it, plays no part: a run for an older
  base that finishes last has another identity and publishes nothing.
- **No run of the present identity has finished yet:** nothing is published
  from older runs. The check stays as the present run left it ("in progress"),
  and that run publishes when it ends.
- **Each plan answer is stored with the identity it was judged under** and
  counts only while that is the present identity. After a new base commit, a
  changed policy (also `require_plan` switched on) or a new version, the
  stored answers of the head count for nothing: an answer judged under the old
  policy cannot end the waiting of the new one, and cannot stay as a too
  strict answer either.
- **The same plan again is a duplicate only under the same identity.** Its
  SHA-256 under another identity does not stop a new analysis; the plan is
  analysed again and stored with the present identity. The allowance counts
  different plans per head, so the same plan sent again after such a change
  does not use it up.
- **The price:** nothing of the plan is stored, so the service cannot judge it
  again itself. GitHub does not start the workflow again when only the base
  branch, the policy or our version changes. With `require_plan` the check
  then says "waiting for the plan" until the workflow is run again; without
  it, the files answer stands alone until then. The line names the reason
  ("the plan was read under an older base or policy").
- **Publication** takes the lock of the head row, works out the present
  identity, reads the files answer of the run with that identity and the plan
  answers with that identity, and publishes the stricter of the two. It never
  publishes "its own" result, so the last publication for a head is right
  whatever the order, also when two runs of the same head finish together.

This is one additive migration (a new table), in stage 1 and no longer "only
if needed".

**Waiting is not a result.** "Waiting for the plan" is never stored. It is
worked out at publication, under the same lock: `require_plan` is on and the
head row holds no plan answer of the present identity. As soon as one such
plan answer is stored the waiting line is gone, and files SAFE with plan SAFE
publishes SAFE. "The strictest answer" is taken over the plan answers of the
present identity only, never over the waiting REVIEW and never over answers
of another identity.

**More than one plan.** Every different plan for the head is analysed, up to
the allowance, and the plan answer is the strictest of those judged under the
present identity. A plan judged only under an older identity adds nothing
until it is sent again. "The first
plan wins" would be wrong: a harmless plan sent first would make the real one
a duplicate.

**What a plan cannot prove, and what `require_plan` is for.** The workflow
that makes the plan is code from the pull request. Its author can send any
plan under a valid token for the right head, whatever the checks in point 2
say; those checks only keep out a run that belongs to another head. So:

- A plan can add findings and never remove one. That part is safe against a
  dishonest author, because the files answer always stands beside it.
- `require_plan` protects against a plan that is missing by mistake: a
  workflow that did not run, failed or was forgotten. It does not protect
  against an author who sends a harmless plan on purpose; that plan ends the
  waiting. The earlier sentence that a wrong plan "can only make the answer
  stricter" was true for the answer and wrong for the waiting.
- The same author can use up the allowance of their own head with ten
  harmless plans; the real plan is then refused. The answer is still the
  stricter of files and the plans read, and the check says "plan allowance
  used up" so that a reviewer sees it. A stale run cannot do this, because it
  is refused before it is counted.
- Closing this needs a plan from a place the author cannot change (a workflow
  on the base branch, or a required workflow of the organisation). That is
  stage 3's question and stays open here.

**A missing plan.** Without a setting, no plan means the files answer alone, as
today. With `require_plan: true` in the policy of the base branch, the answer
until a plan arrives is the stricter of the files answer and REVIEW "waiting
for the plan": a BLOCK from the files stays BLOCK, with the waiting line
beside it. The waiting REVIEW always fails the check. `review_passes_check`
(`github_publish.py`, which turns a finished REVIEW into a neutral check) does
not apply to it: nothing was analysed yet, so there is no finished REVIEW to
let pass. The setting is read from the base, never from the pull request.

**Limits.** Size: own limit for this endpoint (proposal 5 MiB after
reduction; the general limit is 1 MiB). Resources: the plan's limit of the
workspace's plan. Rate: an own allowance per repository, separate from the API and webhook limits. Quota: files and plan
for one head count as one check.

## Stages, each one off by default

| Stage | Content | Migration | Where it runs |
|---|---|---|---|
| 0 | this page | no | - |
| 1 | endpoint behind `BR_GITHUB_PLAN_CHECKS` (off: 404), token check, stricter-answer rule, plan answers per head (a new table) | yes, additive, tested up and down | tests with a fake GitHub and fake keys, disposable PostgreSQL |
| 2 | workflow template and docs; trial in a test repository with a second, test App and a test service | no | not production |
| 3 | a plan may answer a files gap, under a rule the owner accepts | no | after stages 1 and 2 are in use |

Production is touched only when the owner turns the setting on. Until then
every merged stage is dead code behind the setting, and turning it off again is
the rollback.

## What is tested in stage 1

- Token: wrong signature, issuer, audience, expired, another repository,
  another pull request, an event that is not `pull_request`, a run that
  belongs to an older head of the same pull request (refused, not counted).
- Head: stale, closed, fork, repository disconnected between upload and
  publication.
- Answer: each row of the table above; a plan never lowers the answer.
- Race: plan first, files first, both at once; the files run reads before
  the plan run publishes and publishes after it (BLOCK must stay); the same
  plan twice; a harmless plan first and the real one second (the real one
  counts); more plans than the allowance; two runs of one head (another base,
  another policy) that finish together with a plan in between; a run for an
  older base that finishes after the run for the newer base (the newer one
  stays published).
- Identity: a SAFE plan answer, then `require_plan` switched on in the base
  policy (waiting again, the old answer does not count); then the same plan
  sent again (analysed, not a duplicate, waiting ends); the same for a new
  base commit and a new version; a BLOCK plan answer under an old identity
  does not stay.
- Missing required plan: files BLOCK stays BLOCK; files SAFE and files REVIEW
  give a failing REVIEW also with `review_passes_check: true`.
- Waiting ends: required plan, files SAFE, then a SAFE plan publishes SAFE;
  a files-only run that finishes after it publishes SAFE too, not "waiting".
- A full plan with secret values: reduced on arrival, no value in the result,
  the log or the database.
- Setting off: 404, no work, no row.

## Decisions for the owner

- [ ] Way A, B or C
- [ ] `require_plan` in the policy: wanted or not, knowing that it guards against a forgotten plan and not against a dishonest one
- [ ] Proof that a workflow run belongs to the head: the merge commit in the token, or the run asked from GitHub, which needs the new permission "Actions: read" (after a recorded token)
- [ ] Size limit for a reduced plan
- [ ] Which plans of the catalog (`free`, `pro`, `team`, `enterprise`) may send a plan
- [ ] Stage 3 at all: may a plan ever turn a REVIEW from files into SAFE

## Not part of this design

Running Terraform in the service, cloud credentials at BlastRadius, plans from
forks, Terraform Cloud or Atlantis as a source (possible later through the same
endpoint with another proof of origin), and storing plans.
