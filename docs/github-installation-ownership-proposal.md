# How customers prove ownership of a GitHub installation themselves

Status: built on 25 December 2026 with the owner's word, switched off by default
([github.md](github.md#self-service-connection)). Operator registration stays available.

## What was built differently

* **The number from the redirect is not used at all.** The person signs in on GitHub and chooses
  from the accounts GitHub names. The App settings need a callback URL, but not "OAuth during
  installation", so installing and connecting are two separate steps.
* **One new permission: "Members: read-only".** GitHub documents that the list of the signed-in
  person's own memberships (`GET /user/memberships/orgs`) needs none. The first real test showed
  that GitHub leaves an organization out, without an error, until the App may read its members.
* **No new table.** The one-time `state`, a PKCE verifier and the proved accounts are kept for 10
  minutes in the signed, HTTP-only cookie of that browser. They count only for the same user,
  browser session and workspace.
* The user token is also revoked at GitHub after the check, as far as GitHub answers.
* Organization administrators are enough, and every plan can use it. The owner can change both.

## The problem

Anyone can install a public GitHub App on an account they administer. The risk
is the other direction: a workspace claiming an installation that belongs to
someone else, and then reading that account's private Terraform. An
installation number is not a secret, so "type your installation ID" proves
nothing. GitHub confirming that the installation belongs to our App proves
nothing about the workspace either.

## Proposed flow

1. A workspace owner or admin clicks "Connect GitHub" while signed in. The
   server creates a one-time, random `state` value bound to that user, that
   workspace and that browser session, valid for 10 minutes.
2. The browser goes to GitHub's installation page for the App with that
   `state`. The App has "Request user authorization (OAuth) during
   installation" enabled, so GitHub sends the user back to our callback with a
   one-time `code`, the `installation_id` and the same `state`.
3. The server checks the `state` (same session, same workspace, unused, not
   expired) and exchanges the `code` for a short-lived user token.
4. With that user token the server asks GitHub which installations of our App
   **this GitHub user** can access (`GET /user/installations`). The
   `installation_id` from the redirect is only a hint; it is accepted only if
   it is in GitHub's answer.
5. The server then checks that the user is an **administrator of the account**
   that owns the installation: the same user for a personal account, or an
   organization membership with role `admin` for an organization. A member who
   can merely see a repository is refused.
6. The existing checks run unchanged: App ID, account ID, not suspended,
   required permissions. The installation is then registered to the workspace
   with an audit event that records the GitHub user, the account and the time.
7. The user token is discarded immediately. It is never stored, logged or sent
   to the browser.

## Rules that keep it safe

- **Proof comes from GitHub, never from the browser.** Nothing the user types
  or the redirect carries is trusted without GitHub's own answer for that user.
- **One installation, one workspace.** An installation already registered to
  another workspace is refused and shown as "already connected"; moving it stays
  an operator action.
- **Admins only on both sides**: workspace owner/admin and GitHub account admin.
- **CSRF and replay**: the `state` is single-use, session-bound and short-lived;
  the callback accepts only GET with a matching session cookie.
- **Re-check, do not remember.** Ownership is proven at registration. After
  that the existing webhooks (suspended, deleted, repositories removed) and the
  health check keep revoking access as they do today.
- **No new stored secret.** No user token or refresh token is kept.
- **Limits**: a small number of attempts per workspace per hour, and every
  attempt, accepted or refused, is written to the audit log.

## What changes for the operator

Operator registration remains available and remains the fallback (for example
for an enterprise that forbids OAuth for the App). Self-service would be
switched on by a setting that is off by default, so merging the feature would
change nothing in production until the owner enables it.

## Open decisions for the owner

1. Is "organization admin" the right bar, or should an organization owner have
   to approve by a second step (for example a file committed to a repository)?
2. Should self-service be offered to all plans or only after an operator has
   approved the workspace once?
3. The GitHub App settings must be changed (OAuth during installation, callback
   URL, a client secret). That is a production setting and a new secret, so it
   needs the owner's explicit approval and is not part of this proposal.

## References

- [Generating a user access token for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app)
- [List app installations accessible to the user access token](https://docs.github.com/en/rest/apps/installations#list-app-installations-accessible-to-the-user-access-token)
- [Get an organization membership for the authenticated user](https://docs.github.com/en/rest/orgs/members#get-an-organization-membership-for-the-authenticated-user)
