# GitHub App integration

The commercial-beta backend supports GitHub.com Apps. The existing
[Actions integration](github-actions.md) remains available. Provider interactions
are covered by mocked tests; no live App installation, webhook delivery, check or
comment has been verified by this implementation.

## Operator setup

An owner with authority over the intended GitHub account creates an App in
[GitHub developer settings](https://github.com/settings/apps/new) (or the chosen
organization's developer settings). Complete this worksheet before installation:

| Registration field | Operator value |
| --- | --- |
| App name / owner | Choose an available, recognizable name (for example `BlastRadius Private Beta`); record the owning organization/account and key-rotation owner |
| Homepage | Actual owned public product URL, or `https://app.example.com` if using the integrated site; replace example domains |
| App slug / ID | Record the actual GitHub-generated slug and numeric App ID, not the OAuth client ID |
| Webhook | Active, SSL verification enabled; `https://app.example.com/api/github/webhook`; same 32+ character random secret as the server |
| Callback / setup URL | Leave unused while the operator registers installations. For [self-service](#self-service-connection): callback `https://app.example.com/api/github/callback`, no setup URL |
| Installation availability | Choose only the intended pilot audience; install on selected repositories |
| Private key | Generate/download an RSA PEM via the App settings; store it in the secret manager, mount as a private regular file readable by the service UID |

Use these repository permissions only; no organization, administration, workflow,
actions, contents-write or account permissions are needed:

| Permission | Access | Reason |
| --- | --- | --- |
| Contents | Read | Read immutable commit/tree/blob source for comparison |
| Pull requests | Read and write | Revalidate current PR identity/head and create/update the App's result comment (the issue-comment API accepts pull-request write permission) |
| Checks | Read and write | Discover/create/update the App's head-specific check run |
| Members (organization) | Read-only | Self-service connection only: confirm that the person administers the organization |
| Metadata | Read | Identify the selected repository and installation mapping |

Subscribe to pull request events. Installation and installation-repositories
events revoke access when GitHub suspends/uninstalls the App or removes a
repository. The webhook URL is `BR_PUBLIC_URL/api/github/webhook`; select JSON
payloads and configure the same random webhook secret at GitHub and the server.
Do not configure a setup callback as a workspace authorization mechanism.
GitHub App lifecycle events (`installation`, `installation_repositories`) are
provided by GitHub; the operator must verify revocation/removal handling in the
approved test installation. The App analyzes `opened`, `synchronize`, `reopened`
and relevant base-retarget `edited` PR actions.

| Configuration | Requirement |
| --- | --- |
| `BR_GITHUB_APP_ID` | Positive numeric App ID; `0` is disabled |
| `BR_GITHUB_APP_SLUG` | App URL slug, lowercase letters, digits and hyphens |
| `BR_GITHUB_PRIVATE_KEY_FILE` | RSA PEM path, regular private file, mode `0600` or stricter; at most 16 KiB; no symlink |
| `BR_GITHUB_WEBHOOK_SECRET` | Random shared secret, at least 32 characters |
| `BR_PUBLIC_URL` | Browser origin used in private analysis links; HTTPS in production |
| `BR_ADMIN_ENABLED` | `true` only in the trusted local operator environment for registration |

All four `BR_GITHUB_*` values are required to configure the integration. A missing
or unreadable PEM makes configuration status unavailable. Configuration status
only checks local setup; connection and job processing verify provider access.
There is no GitHub OAuth client ID/secret requirement for the operator-managed
flow. GitHub credentials are never returned in JSON, persisted in the database,
passed to the analysis subprocess, or included in comments.

Do not paste the key into an environment variable, build argument or repository.
Some secret mounts use symlinks; those fail this implementation's key-file check.
Choose a regular private mount (or a reviewed private-file materialization step)
with mode `0600` or stricter and the service UID as reader. Rotate the App key
through GitHub's documented overlap procedure: deploy the new key, verify access,
then revoke the old key. Coordinate webhook-secret replacement because this
implementation accepts one active secret, not a dual-secret grace period.

Before registration, the operator must independently verify that the workspace
owner is authorized to connect the GitHub account, for example using an approved
support request verified against both identities. **GitHub confirming that an
installation belongs to this App does not prove workspace ownership.** Record
the verification ticket/reference and run:

```sh
BR_ADMIN_ENABLED=true blastradius-admin github-register \
  WORKSPACE_UUID INSTALLATION_ID GITHUB_ACCOUNT_ID \
  --verification-reference approved-ticket-123
```

The command checks App ID, installation ID, account ID, suspension and permissions
through GitHub, then records the verified workspace mapping and an audit event.
It refuses to move an existing installation between workspaces/accounts. The
verification reference is a nonsecret audit identifier (letters, numbers,
`_ . : / -`, at most 200 characters). Do not put access tokens in it.
Registration is local operator administration, not an HTTP route or a tenant
capability. The operator flag must not be delegated to tenants.

An owner/admin can then connect one verified installation repository to a project.
The owner/admin picks the repository by name from the list on the GitHub page;
no GitHub number has to be typed. Each repository belongs to one project
globally. An installation maps to one workspace. Disconnect preserves the
mapping/tombstone; reconnecting that project revalidates the installation and
repository. A disconnected project can be connected to a different repository
only while it has no pull request runs and no GitHub analyses (for example
after choosing the wrong repository); otherwise the answer is 409
`github_project_has_results` and a new project is needed, so results of one
repository never read as results of another. On such a switch the old
connection row is deleted, a `github.repository_replaced` audit event is
written, and a job that was already claimed for the old connection is
rejected. A delivery that was not claimed yet is matched by its repository
when it is dispatched, so its result always belongs to the repository it came
from. When the App was installed again, the same repository under the new
verified installation of the workspace keeps the connection and its history
(`github.installation_changed`). A repository belongs to its project also
while that connection is disconnected or revoked; the list shows the holding
project of the same workspace. An active connection must be disconnected first. The project metadata's
repository name is descriptive; editing it does not change the authorized
connection.

### Self-service connection

Off by default. With it, an owner or admin of a workspace connects a GitHub account without the
operator. The person signs in on GitHub, and BlastRadius asks GitHub which accounts with the App
that person administers: their own account, or an organization in which they are an active `admin`.
Only those can be chosen. The reasons and rules are in
[github-installation-ownership-proposal.md](github-installation-ownership-proposal.md).

| Variable | Value |
| --- | --- |
| `BR_GITHUB_SELF_SERVICE` | `true` switches it on; it then needs the two values below |
| `BR_GITHUB_CLIENT_ID` | Client ID of the GitHub App (not the numeric App ID) |
| `BR_GITHUB_CLIENT_SECRET` | A client secret of the GitHub App; keep it in the secret store |

### Check merged changes

`BR_REPLAY=false` switches off the check of the
[last merged changes](replay.md#on-the-website-for-a-connected-repository). It is on by default and needs
no other permission.

### Sign-in with GitHub

Off by default. `BR_GITHUB_SIGN_IN=true` adds the button "Sign in with GitHub" beside the OIDC
provider. It needs `BR_AUTH_MODE=oidc`, `BR_GITHUB_CLIENT_ID` and `BR_GITHUB_CLIENT_SECRET`, and uses
the same callback URL, so nothing changes in the GitHub App settings. It does not need
`BR_GITHUB_SELF_SERVICE`. What is read and stored, and what such an account cannot do, is in
[auth.md](auth.md#sign-in-with-github).

In the GitHub App settings, add the callback URL `<BR_PUBLIC_URL>/api/github/callback`. Leave
"Request user authorization (OAuth) during installation" off. The App must be installable on any
account when customers of other accounts use it, and it needs the organization permission
"Members: read-only". Without it GitHub leaves the organization out of the person's memberships,
without an error, and even its owner cannot connect it. An organization that installed the App
earlier must accept the new permission once, under Settings, GitHub Apps.

* `POST /api/organizations/{id}/github/connect/start` returns the GitHub address to open. At most
  10 starts and 10 answers from GitHub count per workspace and hour.
* `GET /api/github/callback` receives the answer and returns to the GitHub page of the workspace.
* `GET /api/organizations/{id}/github/connect` lists the accounts that were proved, for 10 minutes.
* `POST /api/organizations/{id}/github/connect` with `installation_id` connects one of them.

An installation that belongs to another workspace is refused; moving it stays with the operator.
Operator registration keeps working. On 25 December 2026 a personal account and an organization
were connected on the deployed service. A member who is not an admin was tested only with fake
GitHub answers.

After suspension/deletion, connections remain revoked even if an old event is
replayed or an `unsuspend` event arrives. A verified operator must re-register
an active installation, and an owner/admin must reconnect each project.
Repository removal also requires explicit reconnection and fresh provider checks.

## Frontend contract

`GET /api/github/config` is public, contains no secrets, and returns:

```json
{
  "configured": true,
  "available": true,
  "mode": "operator_registration",
  "self_service": false,
  "app_slug": "your-app",
  "installation_url": "https://github.com/apps/your-app/installations/new",
  "reason": "operator_registration_required",
  "permissions": {
    "contents": "read",
    "pull_requests": "write",
    "checks": "write",
    "metadata": "read"
  }
}
```

When unavailable, `installation_url` is `null` and `reason` is
`github_not_configured`. An installation link does **not** complete workspace
registration. Explain the operator step; do not present an OAuth success state
or an arbitrary installation-ID claim form.

All remaining tenant routes use the existing login session. Mutations require
the existing CSRF token, Origin checks and owner/admin role.

| Route | Contract |
| --- | --- |
| `GET /api/organizations/{id}/github/installations` | Any member; `installations` array, at most 100, with `id`, `account_id`, `account_login`, `status`, `verified_at` |
| `GET /api/organizations/{id}/github/installations/{installation_id}/repositories` | Owner/admin; query `q` (at most 100 characters, every word must occur in `owner/name`, case-insensitive), `page` (from 1), `per_page` (1 to 100, default 30), `refresh` (`true` asks GitHub again). Returns `repositories` (`id`, `full_name`, `owner`, `name`, `private`, `connected_project` nullable `{id, name}`), `total` (matches), `available`, `page`, `per_page`, `truncated`, `fetched_at` |
| `GET /api/projects/{id}/github/health` | Any member; `{ "state", "checked_at" }`, always 200. Asks GitHub live and changes nothing stored |
| `PUT /api/projects/{id}/github` | Owner/admin; exact JSON `{ "installation_id": 123, "repository_id": 456 }`; must use a workspace's operator-verified active installation |
| `GET /api/projects/{id}/github` | Any member; `connection` and `latest_run`, both nullable |
| `DELETE /api/projects/{id}/github` | Owner/admin; 204, sets connection `disconnected` |

A connection contains `id` (UUID), `installation_id`, `repository_id`,
`full_name`, `status` (`active`, `revoked`, `disconnected`), and `created_at`.
A latest run contains `id` (digest), `analysis_id` (nullable UUID), `pull_number`,
`base_sha`, `head_sha`, `base_ref`, `head_ref`, `head_repository_id`, `status`,
`error`, and `check_id`. Run states are `pending`, `ready`, `published`, `expired`.
`ready` means analysis finished or failed and publication may need attention.
`published` means delivery succeeded, **not** that the analysis was SAFE;
render the analysis's `decision` and `status`. `error` is a bounded safe code.
Runs outside current workspace retention are omitted.

The analysis API and existing history expose `input_type: "github"`, refs, commit
SHAs, scores, paths, decision and snapshotted trusted policy. Analysis links are
`/dashboard?project=UUID&analysis=UUID`; quota failures link to the project.
Normal workspace authorization and current retention apply to reports and
evidence. The GitHub comment is visible to anyone who can view that PR. It shows the
decision and its reason, up to 3 new paths, 3 new findings and 3 parts that could not be
checked, and the changed lines when at most 6 lines in one file changed. Lines with a
word such as password, secret, token or API key are counted, not repeated. It can name the kind of
rule that blocked the change, but not the policy settings. One setting is visible: when
`review_passes_check` lets a REVIEW pass the check, the comment says so. Problems that existed before the
change are not listed. Names and lines from the PR are shown as plain text.

The repository list is read with an installation token limited to
`metadata: read`, which is never sent to the browser or logged. Only the fields
above leave the server, and repositories whose owner is not the verified account
are dropped. The list is kept in memory for at most 60 seconds per installation
(never on disk), keyed by workspace and installation, and dropped on any
installation webhook; `refresh=true` asks GitHub again, at most once every 5
seconds. Health asks GitHub at most once every 15 seconds per connection.
At most 2000 repositories are read per installation; `truncated` says when the
list was cut. The list is a convenience: `PUT` still checks the installation and
the repository with GitHub before it stores anything.

Health `state` is one of `healthy`, `not_connected`, `disconnected`, `revoked`,
`installation_suspended`, `installation_removed`, `permissions_missing`,
`repository_unavailable`, `rate_limited`, `github_unavailable`,
`github_not_configured`. `rate_limited` and `github_unavailable` mean the check
could not be done, not that the connection is broken.

The list and `PUT` answer 429 `github_rate_limited` with GitHub's waiting time
in `Retry-After` when GitHub limits requests,
503 `github_unavailable` on a GitHub timeout or outage, 409
`github_installation_inactive` or `github_installation_unavailable` when the
installation is suspended, removed or no longer readable, and 409
`github_repository_unavailable` when the repository cannot be reached.

Errors include 401 for missing login, 403 for role/CSRF/Origin violations, 404
for unavailable/cross-workspace resources, 409 for provider/mapping conflicts,
and 503 when GitHub is not configured. A missing provider permission is not
silently downgraded to successful analysis.

## Webhook and worker behavior

`POST /api/github/webhook` uses GitHub's `X-Hub-Signature-256`,
`X-GitHub-Delivery`, and `X-GitHub-Event`. HMAC-SHA256 covers the exact raw bytes,
compared in constant time before JSON parsing. The existing middleware enforces
`BR_MAX_BODY_BYTES` (default 1 MiB), rejects content encoding, bounds receive time
to 15 seconds. These limits and the signature check are unchanged.

Webhook requests do not count against the per-address `api` limit
(`BR_RATE_LIMIT`), and API requests do not count against the webhook limits, so
a burst of deliveries and normal use of the service cannot block each other.
The middleware reads the bounded body, checks the signature in constant time,
and then counts the request in one of two places:

- **Correctly signed deliveries** share one allowance for the whole service:
  `BR_WEBHOOK_RATE_LIMIT`, default 600 per minute. It is not per address,
  because GitHub sends from few addresses and only GitHub knows the secret. It
  bounds how fast deliveries can be written to the database; 600 a minute is
  far above a normal burst (one push to a repository with many open pull
  requests sends one delivery for each). Above it the answer is 429
  `rate_limit_exceeded` and nothing is stored.
- **Failed requests** (wrong or missing signature, body too large, bad
  `Content-Length`, receive timeout, disconnect) count per sending address, 30
  per minute. After that the address gets 429 before its body is read, for the
  rest of that minute. A wrong signature therefore costs at most one hash of a
  bounded body, 30 times a minute per address, and never uses the allowance of
  signed deliveries.

Known limit of this choice: while an address is blocked for failed requests, a
signed delivery from the same address is refused too. A stranger cannot cause
that for GitHub's addresses, because the address is taken from the connection or from the one header the
host's proxy sets (`BR_CLIENT_ADDRESS_HEADER`, see
[deployment-render.md](deployment-render.md)). If that header is not available,
all senders share one address and one allowance of failed requests.

### Recovering a missed delivery

GitHub does **not** send a failed delivery again by itself
([GitHub documentation](https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries),
read on 2026-12-24). A delivery answered with 429, 503 or a timeout is not stored,
and that pull request gets no check until one of these happens:

1. **A new push to the pull request** (or closing and reopening it). This sends
   a new event and is the simplest recovery for a user.
2. **Manual redelivery by the App owner**: GitHub App settings, Advanced,
   Recent Deliveries, Redeliver. GitHub keeps deliveries for 3 days
   ([Redelivering webhooks](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/redelivering-webhooks)).
   A redelivery is signed like the original and is accepted as a normal
   delivery, because the refused one was never stored.

When it starts and then every 5 minutes, the service asks GitHub for the deliveries of the last
3 hours and has those sent again that failed and were never stored (at most 10 a round and 3 times
each), so the two steps above are needed only for what this misses. A message about the
installation is not sent again when GitHub lists a newer one for the same installation. The "Re-run"
button of a GitHub check sends a `check_run` event, which this service ignores.

Delivery IDs are limited to 100
alphanumeric/hyphen characters. Verified supported webhook metadata is persisted
after validation and the request returns 202 after commit; pull-request and
installation payloads contain metadata only, never Terraform source or tokens.

PR `opened`, `synchronize`, `reopened` and relevant base-retarget `edited` actions
are analyzed. Unsupported events
or actions return 202 with `status: ignored` after signature validation.
Lifecycle events return `handled`; accepted PRs return `queued`. A duplicate
delivery ID or event/body digest returns `duplicate`. Reusing an ID with other
content returns 409 for supported persisted events; unsupported events are not
recorded, so reusing their IDs is not detected by design. Invalid signatures
return 401; invalid supported payloads return 400. The backlog cap
(`MAX_PENDING_DELIVERIES=1000`) returns 503 with
`github_backlog_full` without persisting the new delivery. Payloads are cleared
when a delivery reaches a terminal state, and signed redelivery re-arms rejected
rows. When the job semaphore is full, the persisted delivery is deferred (`202`)
and dispatched when a slot frees.

Each PR is re-read using a repository-scoped read token. Installation, repository,
PR number, open state, head/base repository IDs, refs and SHAs must match.
Repository renames use the provider's canonical name after stable-ID/account
validation; payload URLs are ignored. Fork head commits are fetched only through
the authorized **base repository** Git API. An inaccessible fork commit fails
with REVIEW; there is no fallback that grants write tokens to fork code.

Source is fetched by commit/tree/blob SHA, with a SHA-1 Git object integrity check
on each blob. Truncated trees and invalid paths fail closed. The configured
plain `.tf` files with simple names in the configured `terraform_root` are read. The folders of
[local modules](coverage.md#local-modules-in-source-files) that it calls are read too,
within the same limits; other folders are not. A `.tf.json` file, a `.tf` file with an unusual name
and a Git LFS pointer in the root are left out and named: the other files are checked, the answer is
REVIEW at best (`UNSUPPORTED_HCL_JSON`, `TERRAFORM_FILE_NOT_READ`), and a BLOCK found in the files
that were read stays. The same holds when no other file is left, and when `terraform_root` itself is
a link or a submodule (`UNFOLLOWED_LINK`): then nothing is read and the answer is REVIEW. For
binary/NUL data, invalid UTF-8, a submodule inside the folder, too many or too large files and an
empty Terraform snapshot, the check stops and requires review.
`.tfvars` contents are never fetched, because they can hold secrets; a changed one is noticed.
The engine also marks unsupported Terraform semantics incomplete.
Scripts, workflows, Terraform, providers and modules are never executed.
When Terraform files of other folders change, the App also reads the `.tf` files of the repository to see
whether one of those folders gives values to the analyzed folder. Up to 40 files are read one by one, more
of them in groups of 100 with one GraphQL question per group. A text counts only when it has the digest that Git
knows. When the files are too many or too large (24 groups, 300 KB in a group, 256 KB in a file), or
GitHub does not give a group, the answer is REVIEW and names a file that changed. A few files that are missing
in a group are read one by one. When GitHub fails there, the check stops and requires review, as for any other file.

Admission and quota accounting use the existing workspace lock and monthly quota.
A pull request counts once a month, not once for each push (see [metering](billing.md#metering)),
even when its analysis fails. Policy is captured from trusted
workspace/project/default settings at admission, never from candidate files.
The existing isolated subprocess receives only bounded source and policy data.
PR identity and run state stay in the control process. Worker timeout/resource
limits and normalized evidence persistence are unchanged.

## Publication and bounds

Checks use the name `BlastRadius`, the immutable head SHA and a deterministic
external ID incorporating connection, PR/base/head/ref identity, root, trusted
policy, package version and integration protocol revision. Before each check or
comment mutation, current PR identity/head and local authorization are rechecked.
Provider installation permissions are revalidated at publication. Publication is
serialized by the single GitHub control worker.

Only a complete `SAFE TO MERGE` result produces a successful check. BLOCK,
REVIEW, fetch/parser/worker failures and quota failures produce a failing check.
The rule [`review_passes_check`](policy.md) lets a finished REVIEW give a neutral
check instead; it changes nothing for BLOCK, for an analysis that could not run or
for one that found nothing to analyze. The App does not report on a merge queue yet.
When identity or authorization cannot be trusted, no check/comment is written;
configure the GitHub check as required to keep a missing result from authorizing
a merge. Checks/comments cannot atomically prevent a head change on GitHub.

Exactly one marked comment is updated when its author is a bot and
`performed_via_github_app.id` matches this App. Human look-alikes and other Apps'
comments are never changed. The marker is `<!-- blastradius-app-result -->`.
The comment contains the decision, the new path, the changed lines, the score, the commit,
the private analysis link and model/retention limitations. New heads update the same comment.

When the target branch has no `.tf` file in the project's folder yet, the App compares with an empty
folder, so the first Terraform files get a normal answer and everything in them counts as new. When the
same change also changes, moves or removes a Terraform file in another folder, the answer is at least REVIEW:
parts may have moved, and what they lost on the way is not shown. A folder whose last `.tf` file is removed is
compared with an empty one too. `--repo` follows the same rules.

When a change could not be checked, the comment says why and what helps: the file and line of a
syntax error (and whether the target branch already had it), a folder without `.tf` files, a folder
that is too large, a used-up monthly limit, or missing access on GitHub. The texts are in
`blastradius/server/github_failures.py`; the check stays failed in all these cases.

| Limit | Value |
| --- | --- |
| API origin | Fixed `https://api.github.com`; no redirects/proxy environment |
| API headers | Version `2022-11-28`, JSON, identity content encoding |
| Per-client request budget/deadline | 160 attempts / 90 seconds |
| HTTP timeout | 5 seconds; 3-second connection timeout |
| API response size | 2 MiB |
| GET retries | At most 3 attempts, bounded backoff |
| Mutation HTTP attempts | One; uncertain POSTs reconcile by reads |
| Publication passes | At most 2 per delivery attempt |
| Delivery retries | At most 3 automatic attempts (30 s × attempt backoff); signed redelivery re-arms `rejected` rows |
| Recursive tree | At most 10,000 entries, never truncated |
| Source | `BR_MAX_FILES` (60) per snapshot, modules included; half `BR_MAX_BODY_BYTES` source bytes per snapshot; combined serialized input at most `BR_MAX_BODY_BYTES` |
| Check discovery | At most 100 checks at the head |
| Comment discovery | At most 500 comments |
| App JWT / installation token | JWT lifetime at most 10 minutes; token expires in 1–61 minutes and is scoped to exactly one repository |

Tokens are minted separately for source reads and publication, requested with
only the necessary permissions, used in memory and discarded. They are not
cached. GET retries are bounded; writes are not blindly retried. Intent is stored
before a check/comment POST. If the response is lost, a matching remote object
is discovered and reused. If it cannot be found, publication stops with a
`github_*_reconciliation_required` error rather than creating another object.
An operator must investigate that state; there is no unsafe automatic flag-reset
endpoint.

## Storage, recovery and limitations

During lease handoff, webhook intake is intentionally unfenced: a verified request
is persisted and returns `202` even while the current owner drains. Delivery rows
move through `pending`, `retryable`, `queued`, `handled`, or terminal `rejected`
states. `BR_SHUTDOWN_DRAIN_SECONDS` bounds the shared drain window; queued GitHub
work is cancelled only after that deadline while ordinary analyses continue within
the same window. Demo startup uses `BR_DEMO_CACHE` when configured, logging
`demo.cache_loaded` or a `demo.cache_miss` reason; a rebuild logs
`demo.build_fallback`. Lifecycle logs include `service.starting`, `service.ready`,
`service.shutdown_started`, `service.stopping`, and lease acquisition/release
events.

Alembic migration `0003` adds `github_installations`, `repository_connections`,
`github_deliveries` and `github_runs`; it is additive after `0002` and preserves
the populated `0001` upgrade path. Stable GitHub IDs use signed 64-bit columns.
Workspace/project deletion cascades mapped rows. Analysis deletion/cleanup
nulls the run's analysis link without deleting replay/publication protection.

The existing single-process service lease is required. Supported webhook payloads
are retained until the delivery reaches a terminal state. Interrupted deliveries
are re-armed and replayed by the next lease owner with bounded attempts
(`MAX_ATTEMPTS=3`) and a `30s × attempt` backoff. Interrupted GitHub analyses
are rerun from a fresh analysis record. An identical redelivery of a retryable
row is a duplicate and preserves its backoff; only a payload-less row is re-armed
by redelivery. Manual redelivery is needed only after terminal `rejected`.
Retention is limited to plaintext webhook metadata, with payloads cleared at
terminal state; delivery rows are covered by the same database backups and
retention controls as other service rows.
Security deduplication hashes and publication tombstones remain stored; there is
no automatic age purge of GitHub delivery rows or old run metadata. Current
retention gates all report reads and run status visibility, and normal operator
cleanup removes evidence. Authenticated pull-request `edited` events are
revalidated against GitHub and base retargets produce a new analysis, including
when the head is unchanged. Unchanged edits reuse the existing run.

After a workspace policy, Terraform root or model change, require a new head
commit and its fresh completed check before merging. Changing configuration alone
does not refresh existing checks; replaying the original body cannot do so.
There is no authorized refresh endpoint. Keep merges paused until that new-head
check completes. Same-head required-check behavior after base retargeting still
needs real GitHub acceptance; local provider mocks do not establish hosted merge
behavior.

The example and repository Actions gates also run on PR edits and use
`--fail-on-review`: REVIEW and BLOCK both fail the gate. Historical hosted green
checks documented before this change are not evidence of complete SAFE analysis
under the current model. The immutable example analyzer pin supports the flag;
hosted acceptance of this stricter gate
remains a release-owner action.

The integration currently supports GitHub.com, one explicit Terraform root,
one repository per project and installations that the operator registers or, when switched
on, that customers connect themselves.
GitHub Enterprise, distributed
queues and production provider acceptance remain future
work. A new engine release must advance the package/model version before
re-analyzing identical inputs. Source-provider and publication budgets are
separate so analysis runtime cannot spend the publisher's deadline.

## Provider references

- [Webhook signature validation](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
- [Installation-token authentication](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation)
- [Installation API](https://docs.github.com/en/rest/apps/installations)
- [Pull requests](https://docs.github.com/en/rest/pulls/pulls#get-a-pull-request)
- [Git trees](https://docs.github.com/en/rest/git/trees#get-a-tree)
- [Git blobs](https://docs.github.com/en/rest/git/blobs#get-a-blob)
- [Check runs](https://docs.github.com/en/rest/checks/runs)
- [Issue comments](https://docs.github.com/en/rest/issues/comments)
- [Webhook redelivery](https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries)
- [Registering a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app)
- [Webhook events and lifecycle](https://docs.github.com/en/webhooks/webhook-events-and-payloads)
- [Managing App private keys](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps)
