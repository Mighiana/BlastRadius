# Plans and commercial beta

Payments are unavailable. There is no checkout, customer portal, payment webhook,
card collection, subscription activation, or payment SDK. Old payment endpoints
are removed. `BR_STRIPE_*` variables are ignored. No environment flag enables
payments. Starter and Team prices are proposed; these plans cannot be purchased.

`blastradius/server/plans.py` is the source of truth. `GET /api/plans` returns its
public catalog, names, limits, proposed pricing, assignment method and feature flags.
The plan with the name Starter has the code `pro`: the code is stored in workspaces and is
older than the name. The API and `assign-plan` use the code, people see the name.
`/api/me` embeds each workspace's effective usage, limits and features, including
operator-configured Enterprise overrides.

| Plan | Code | USD a month | USD a year | Active projects/repositories | Changes / UTC month | History | Members including pending invitations |
|---|---|---:|---:|---:|---:|---:|---:|
| Free | `free` | 0 | – | 1 | 75 | 30 days | 3 |
| Starter | `pro` | 29 proposed | 290 proposed | 5 | 500 | 90 days | 5 |
| Team | `team` | 99 proposed | 990 proposed | 25 | 5000 | 365 days | 25 |
| Enterprise | `enterprise` | Contact; no fixed price | Contact | Configurable | Configurable | Configurable | Configurable |

A year costs ten months. The pricing page also announces an offer: when sales start, the first
10 teams get Team for $49 instead of $99 a month in their first year and give honest feedback. Nothing in the
code applies it, because there are no payments; it has to be set up together with them.

Enterprise defaults use Team limits until explicitly configured by an operator.
Every new workspace starts on Free. All plans support JSON and Markdown reports.
All plans have invitations and role management, up to their number of members. Starter adds
project policy editing and SARIF. Team adds the organization default policy and manager audit
visibility. Enterprise includes the
implemented Team features with configurable limits. Priority queues, payments,
SAML and unimplemented services are explicitly unavailable.

The browser may show **Request early access** or a usage explanation, never a
fake upgrade button. `402` means an enforced entitlement or quota rejection, not
a request to provide card details. A workspace owner can inspect plan identity;
even an owner cannot change the plan over HTTP. Only an operator with database
access can run [beta administration](operations.md#beta-administration).

The operator can also give single workspaces more changes a month, without access to the
database: `BR_MORE_CHECKS=<workspace id>=100`, several separated by commas. The id is written in
lower case, the number is 1 to 999999. It counts from the next
start of the service. It changes nothing else, and a number below the plan's has no
effect. The service does not start with a value that it cannot read.

## Metering

The limit counts changes, not checks:

* A pull request counts once a UTC month, at its first check. Its later checks in that month
  cost nothing, however often it is updated. When the limit is reached, pull requests that
  already counted this month are still checked until they would count once more, and new
  ones are refused.
* A pull request with more than 20 checks in a month counts once more for each further 20
  (`CHECKS_PER_CHANGE` in `plans.py`), so one pull request cannot use the service without end.
* An upload counts each time.
* A pull request that was refused for the limit did not count, so its next check is refused too.
  Deleting a result does not make its pull request count again.

`already_counted` in `blastradius/server/quotas.py` decides this from the stored GitHub runs. The
time of a run is the time of its reservation: a check that the service interrupted keeps it in
the same month. When it runs in a later month it gets a new time, and the rules above apply to
that month: it counts, or is refused when the limit is reached, unless its pull request already
counted there. In the API the counter keeps its old name `analyses`.

Quota is reserved before enqueue, under an organization
row lock on PostgreSQL or `BEGIN IMMEDIATE` on SQLite. A full queue or rejected
request consumes no quota. Accepted jobs count even when they later fail, time
out, or are deleted. One exception: when the service itself stops an uploaded
check (`server_restarted`, `service_lease_lost`) or cannot start it
(`dispatch_failed`), the check is returned to the month it was charged in.
Interrupted GitHub checks rerun without a second charge in the same month instead. UTC calendar months reset naturally with a new usage row.
There is no overage billing.

`GET /api/organizations/{id}/usage` (any member) also returns what is left and
when the month ends:

```json
{
  "period": "2026-12",
  "analyses": 20,
  "limits": {"projects": 1, "analyses_per_month": 75, "retention_days": 30, "members": 3},
  "remaining": {"analyses_per_month": 55, "projects": 0, "members": 2},
  "resets_at": 1798761600.0
}
```

`remaining.members` counts pending invitations as used seats, like the
enforcement. A value is never negative: after a downgrade a workspace can hold
more than its limit, and then nothing is left. `resets_at` is the first second
of the next UTC month. Projects and seats do not reset; only the monthly
counters do.

`GET /api/organizations/{id}/usage/history?months=12` (any member, 1 to 36)
lists stored months, newest first, as `{period, analyses, exports}`. A month
without activity has no entry. Deleting an analysis does not change a month.

`GET /api/organizations/{id}/plan-history?limit=20` (owner and admin, on every
plan, 1 to 100) lists plan changes, newest first, as `{changed_at, before,
after, limits}`. It reads the existing `plan.assigned` audit events; the full
audit list stays a Team feature.

The refund and a new reservation cannot overwrite each other: the refund runs
in the transaction that records the check's final event, and that insert waits
for a reservation that holds the workspace row. `tests/test_usage_quotas.py`
runs both at the same time on SQLite and PostgreSQL.

Active projects consume slots; archived projects release a slot and cannot run
new analyses. Restoring a project checks capacity. Members and unexpired,
unrevoked, unaccepted invitations share one seat budget. Each pending invitation
reserves a seat, including repeat invitations for the same email. Revoke stale
links to release their reservations. Acceptance swaps its reserved seat for a
membership atomically. JSON, Markdown and SARIF report/artifact downloads increment
the monthly export counter; ordinary analysis reads and `format=web` do not.
Downloads are counted requests, not unique viewers.

Downgrades do not remove projects or members, reset usage, or rewrite completed
policy snapshots. Existing members keep their roles and access; invitations need a
free seat. Excess active projects can be archived
or deleted. New reservations stop at the lower limit. Advanced policies remain
stored but only apply to new jobs while entitled. SARIF gates apply to all
persisted report endpoints, including nested SARIF inside JSON. Public synthetic
demo evidence remains available in all formats.

Retention changes apply immediately at read time. Data outside the current plan
window cannot be read/exported, even before cleanup. See [data lifecycle](data-lifecycle.md)
and the [future billing boundary](billing-future.md).
