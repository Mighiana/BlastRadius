# Design: billing without a named provider

Status: proposal, not built. **Payments stay off.** This page adds no code, no
migration, no setting and no provider. It fills in what
[the boundary](billing-future.md) asks to be designed first. Tax, paying a refund and
invoices are the provider's work and are not designed here.

## One rule

The provider is the source of what was paid. BlastRadius stores a copy and
turns it into one value, `Organization.plan`, through the same lock and audit
step as the operator command (`admin.assign_plan`). Quotas, API and website
keep reading the plan catalog and never ask about payment.

```
provider event -> adapter (checks signature, translates) -> neutral event
               -> subscription state -> Organization.plan + audit event
```

Only the adapter knows the provider. Everything to its right is provider-free
and is tested with a fake provider.

## Subscription states

| State | Meaning | `Organization.plan` |
|---|---|---|
| `none` | never paid, or ended | `free` |
| `pending` | a checkout was started and no payment is confirmed yet | `free` |
| `active` | paid for the present period | the paid plan |
| `past_due` | a payment failed, grace period runs | the paid plan |
| `cancelling` | cancelled, the paid period still runs | the paid plan |
| `ended` | period over or grace period over | `free` |

A plan set by the operator (beta grants, Enterprise by agreement) is marked
`source = operator`. Billing events never change such a workspace; they are
recorded and shown to the operator.

## Changes

| Case | Rule |
|---|---|
| Upgrade | at once, when the provider confirms the payment; never from a browser return address |
| Downgrade | at the end of the paid period; a notice by email and in the workspace when it is asked for and when it happens |
| Cancellation | state `cancelling`, paid plan until the period ends, then `free`; can be undone until then |
| Failed payment | state `past_due`, paid plan stays for a grace period (proposal: 14 days); notices on day 0, 7 and 13; then `ended` |
| Payment arrives during grace | back to `active`, no loss |
| Checkout started | state `pending`, plan stays `free`; the row holds the provider's checkout id and when it runs out. A confirmed payment moves it to `active`; when the checkout runs out unpaid, back to `none` |
| Refund or chargeback | stored and shown to the operator; a full refund or a lost chargeback of the running period ends it (`ended`, plan `free`); a partial refund changes nothing; an open dispute changes nothing until it is decided |
| After any move to `free` | nothing is deleted; limits apply as after an operator downgrade today (remaining quota never negative, retention by the usual cleanup) |

## What a subscription stores

A change that happens later must not depend on an event arriving at that
moment, so its target and its time are stored when it is decided:

| Field | Set when | Used for |
|---|---|---|
| `period_end` | every confirmed payment | the end of `cancelling`, the moment of a downgrade |
| `next_plan` | a downgrade is asked for (empty otherwise; cleared when it is undone or done) | the plan the workspace gets at `period_end` |
| `grace_until` | the first failed payment of a period (cleared when a payment arrives) | the move from `past_due` to `ended`, and the notice days |
| `checkout_id`, `checkout_expires` | a checkout is started | finding a payment whose event was lost |

A daily step applies what is due from these fields (`period_end` or
`grace_until` in the past), in the same transaction and with the same audit
event as an event would. An event that says the same later finds nothing to
change.

## Events from the provider

- **Signed.** The signature is checked over the raw body in constant time,
  before parsing, with a bounded body and its own rate limit, as for GitHub
  webhooks. A wrong signature gets 401 and no row.
- **Repeated.** Every event has the provider's id. It is stored once (unique
  key); a repeat answers 200 and does nothing.
- **Out of order.** Each subscription keeps the time of the newest event
  applied. An older event is stored and not applied.
- **Same time.** Two events for one subscription with the same time cannot be
  ordered. Neither is guessed: both are stored, and the service asks the
  provider for the present state of that subscription and applies that.
- **Old.** An event older than the tolerance (proposal: 5 minutes for the
  signature time) is refused, so a recorded request cannot be sent again later.
  A provider that repeats a failed delivery hours later may keep the old
  signature time. Such a repeat is refused too (400, no row): the tolerance is
  not widened for it. The daily comparison below then repairs the state, at the
  latest one day later. Accepting it because the event id is new would open the
  replay again for every event the service has never stored.
- **Lost.** A daily comparison asks the provider for the state of every
  subscription that is not `none` and repairs differences through the same
  step. It reports each repair. `pending` is included: when the event of the
  first successful payment is lost, the workspace would otherwise stay
  unpaid for ever, because nothing was there to compare. The comparison asks
  the provider about each stored `checkout_id` and, where it was paid, makes
  the workspace `active` as the event would have. A workspace that never
  started a checkout has no row and is not asked about. This needs a provider
  that can be asked about a checkout by its id: one more point for the choice
  of the provider.
- **Who it belongs to.** The workspace id is set by the server when the
  checkout is created and comes back inside the signed event. A plan name, a
  price or a workspace id from the browser is never proof.
- Only an owner of the workspace can start a checkout or cancel.

## Audit

Every change of state writes one audit event in the same transaction as the
plan change: `billing.state_changed` with before, after, the provider's event
id and the reason. `plan.assigned` is written as today, so the plan history in
the workspace needs no change. No card data, no address and no full provider
payload is stored; only ids, state, plan, and the fields of "What a
subscription stores".

## Test mode

- A workspace's billing is either `test` or `live`, set by the server. A test
  event can never change a live workspace, and the other way round: the two
  use different signing secrets and the mode is part of the unique key.
- A fake provider in the tests sends signed events: every row of the tables
  above, repeats, wrong order, wrong signature, old events, an event for an
  operator-set workspace, a lost event repaired by the comparison, a lost
  first payment found through the stored checkout, a downgrade and the end of
  a grace period that happen with no event at all.
- With billing off (the default, and the only state today) the endpoint is
  404, no checkout can start and nothing is written.

## Notices

The service sends no e-mail today (there is no mail code in it). The notices
in the table above are shown in the workspace in any case. E-mail needs a
sender (a mail service or the provider's own payment mails), which is one more
owner decision; until then the grace period relies on the workspace notice and
on the mails the payment provider sends itself.

## What it would need, when the owner decides

- Two additive tables (`subscriptions`, `billing_events`) by a new migration,
  tested up and down on a disposable PostgreSQL. Migration 0006 removed the old
  ones; they do not come back in the old form.
- One setting to turn billing on, one adapter module, one endpoint.
- Owner decisions: the provider, who is the seller for tax, the grace period,
  what a refund does to the plan (proposal above), whether a yearly period
  exists, who sends e-mail notices.

## Not in this design

Usage-based prices, seats billed one by one, coupons, trials that turn into a
paid plan, more than one subscription per workspace.
