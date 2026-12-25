# GitHub App owner setup worksheet

This is the fill-in worksheet for the hosted beta at
<https://blastradius-hulf.onrender.com>. For protocol behavior, security
boundaries, and API details, see [GitHub App integration](github.md).

## App metadata

| GitHub App field | Enter this value |
| --- | --- |
| Suggested App name | `BlastRadius Beta` |
| Homepage URL | `https://blastradius-hulf.onrender.com` |
| Callback URL | None, unless customers connect accounts themselves: `https://blastradius-hulf.onrender.com/api/github/callback` |
| Webhook URL | `https://blastradius-hulf.onrender.com/api/github/webhook` |
| Webhook active | On |
| SSL verification | On |

Record the owning account, App slug, numeric App ID, installation owner, and
key-rotation owner in an access-controlled operator record.

## Webhook events

Enable exactly these events for the beta App:

- Pull request
- Installation
- Installation repositories

## Permissions

Repository permissions:

| Permission | Access | Why |
| --- | --- | --- |
| Contents | Read | Required to inspect repository contents |
| Pull requests | Read/Write | Required to process PRs and publish or update PR comments |
| Checks | Read/Write | Required to publish or update checks |
| Metadata | Read | Required by GitHub App APIs |

Organization permissions: **none**.

## Secrets and private key

Generate a webhook secret of at least 32 random characters:

```bash
python -c "import secrets;print(secrets.token_urlsafe(48))"
```

Generate the private key in the GitHub App settings. Upload it to Render as a
Secret File at:

```text
/etc/secrets/github-app.pem
```

The mounted key must be a regular file. Render Secret Files can expose a
symlink or group-readable permissions, which fail this implementation's
key-file check (`/api/github/config` reports `"available": false`). The
container entrypoint materializes the mounted path into a private regular
file (mode `0600`) before startup, so the rendered mount does not need
adjustment.

## Hosted environment variables

Set all four values together:

| Variable | Value |
| --- | --- |
| `BR_GITHUB_APP_ID` | Numeric App ID |
| `BR_GITHUB_APP_SLUG` | GitHub-generated App slug |
| `BR_GITHUB_PRIVATE_KEY_FILE` | `/etc/secrets/github-app.pem` |
| `BR_GITHUB_WEBHOOK_SECRET` | The generated webhook secret |

The production configuration rule requires all four variables to be set
together; partial GitHub App configuration is rejected.

## Let customers connect GitHub themselves (optional)

Off by default. In the GitHub App settings:

1. Add the callback URL `https://blastradius-hulf.onrender.com/api/github/callback`.
2. Leave "Request user authorization (OAuth) during installation" and "Setup URL" empty.
3. Generate a client secret, and note the client ID (not the App ID).
4. Make the App installable on any account, not only on your own.
5. Under "Permissions & events", set the organization permission "Members" to "Read-only".
   An organization that installed the App earlier must accept this once.

In Render, add `BR_GITHUB_CLIENT_ID`, `BR_GITHUB_CLIENT_SECRET` and
`BR_GITHUB_SELF_SERVICE=true` together. To switch it off again, remove
`BR_GITHUB_SELF_SERVICE`. Never paste the secret into a chat, an issue or the
repository.

## Operator registration

Registration is an operator-only action:

```text
blastradius-admin github-register …
```

It requires `BR_ADMIN_ENABLED=true` and must run only in a trusted operator
environment, never on the web service. After registration, the workspace owner
or administrator connects the selected repository through the normal
workspace flow.

## Live acceptance checklist

- [x] Install the App on one test repository.
- [x] Open a pull request.
- [x] Expect one comment, one check, and a link to the hosted analysis.
- [x] Push a new commit and confirm the existing comment is updated rather than
      duplicated.
- [ ] Send a forged webhook signature and expect `401` or `403`.
- [ ] Uninstall the App and confirm the installation is revoked.

The marked steps passed on 25 December 2026 on the deployed service, in pull request #133.
The two open steps have only been tested with fake GitHub answers. The mock regression coverage includes:

- `test_forged_signatures_do_not_queue` — signature validation;
- `test_product_milestones_and_replay_are_exactly_once` — installation mapping
  and stable processing;
- `test_head_is_rechecked_before_every_publishing_mutation` — stale-head
  behavior;
- `test_removed_provider_permissions_reject_without_work` and
  `test_permissions_removed_after_analysis_block_publication` — permissions;
- `test_uncertain_mutations_reconcile_without_duplicates` and
  `test_human_marker_not_modified_and_bot_comment_updated_on_new_head` — one
  stable comment;
- `test_status_config_csrf_and_tenant_registration_boundary` — tenant
  isolation;
- `test_forks_are_read_through_base_repo_and_never_executed` — never executing
  code.
