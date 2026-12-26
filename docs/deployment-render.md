# Render deployment

This guide deploys the integrated FastAPI and React service with a Render-managed
PostgreSQL database. The repository's root `render.yaml` is the Blueprint for
this deployment.

The free-tier container command invokes
`sh /app/scripts/container-entrypoint.sh migrate-serve`, which runs migrations
before starting the web process. When the database already has the newest
migration, the migration step is skipped after a short check.

## Create the Render resources

1. Connect or fork the GitHub repository in Render.
2. Choose **New → Blueprint**.
3. Select the branch that contains the intended release.
4. Render reads `render.yaml` and creates one web service and one PostgreSQL
   database with the declared settings.
5. In the web service environment, set `BR_PUBLIC_URL` to the exact public
   origin Render serves, for example:
   `https://<service>.onrender.com`.

`BR_PUBLIC_URL` must match the hostname used by the browser. If a custom domain
is added later, change `BR_PUBLIC_URL` and re-register the OIDC redirect URI for
that hostname before asking users to sign in.

The Blueprint leaves the public URL and OIDC values as operator-supplied
settings. Do not commit those values or any credentials to the repository.

## Configure OIDC

Google is one example provider:

1. Open Google Cloud Console.
2. Go to **APIs & Services → Credentials**.
3. Create an **OAuth client ID** for a **Web application**.
4. Add this authorized redirect URI:
   `https://<service>.onrender.com/api/auth/callback`.
5. Set the service's `BR_OIDC_ISSUER` to `https://accounts.google.com`.
6. Copy the generated client ID and secret into `BR_OIDC_CLIENT_ID` and
   `BR_OIDC_CLIENT_SECRET`.

Use the exact issuer and callback for the hostname in `BR_PUBLIC_URL`. Provider
setup screens and pricing can change; verify the current Google and Render
instructions before production use.

Keep the Google consent screen in **Testing** mode during the private beta and
add each invited tester as an OAuth test user; see
[Google sign-in for private-beta testers](oidc-beta-testers.md) for the exact
owner steps and for what changes when sign-in is later made public.

## Deploy and verify

Deploy the Blueprint after configuring the environment. The `migrate-serve`
container command runs the packaged migrations first and only starts the web
process after they succeed. `BR_AUTO_MIGRATE=false` remains set because the
explicit migration step is separate from the serving process. Verify:

```text
https://<service>.onrender.com/health/live
https://<service>.onrender.com/health/ready
```

The live endpoint confirms that the process is serving. The ready endpoint
confirms that migrations, the service lease and demo fixtures are available.
Then open the service in a browser and complete a real OIDC sign-in.

The image demo cache is built with the default `BR_MAX_RESOURCES`.
Overriding it at runtime logs `demo.cache_miss` with reason `settings` and
rebuilds the demos in the background; the service continues serving and
accepting webhooks while this happens, but `/health/ready` remains 503 until
all demos are built. `BR_JOB_TIMEOUT` and `BR_MAX_BODY_BYTES` may be overridden
freely because they do not change completed demo results. The cache generator
(`python -m blastradius.server.demos`) uses the default limits and has no
build-time override, so either keep the runtime default for
`BR_MAX_RESOURCES` or accept the background rebuild on each cold start.
If the background build fails, `demo.build_failed` is logged and readiness
remains 503; redeploy with a rebuilt image after correcting the failure.

## Zero-downtime deploy settings

Render can start the replacement container before stopping the old one. The old
process temporarily owns the database service lease, so the replacement uses
`BR_LEASE_WAIT_SECONDS=120` to remain live while retrying acquisition. During
that interval `/health/live` remains successful, `/health/ready` returns 503,
and database requests are fenced with 503 responses. Once the old process
releases the lease, the replacement completes startup and becomes ready. A
replacement that cannot acquire the lease before the deadline invokes the
startup fatal hook.

The server process never reads `Forwarded` or `X-Forwarded-*` headers. Two
things replace them:

- **Scheme.** `BR_TRUST_PROXY_HEADERS=true` is set in the Blueprint because
  Render's proxy is the sole network peer and ends HTTPS. With it, the
  application treats every request as HTTPS when `BR_PUBLIC_URL` is an `https`
  address. Cookies and Origin checks are derived from `BR_PUBLIC_URL` as before.
- **Client address for request limits.** Render puts every web service behind
  Cloudflare, and Cloudflare sets `CF-Connecting-IP` to the address that
  connected to it
  ([Cloudflare HTTP headers](https://developers.cloudflare.com/fundamentals/reference/http-headers/#cf-connecting-ip),
  read 2026-12-24). The application uses that header when it runs on Render,
  which it detects from `RENDER=true`
  ([Render default environment variables](https://render.com/docs/environment-variables),
  read 2026-12-24). Nothing has to be set in the dashboard. An IPv6 address is
  counted by its /64 network.

If the header is missing, repeated, or not one IP address, the request is
counted for the network peer. Behind the proxy that is one shared limit for all
such requests, never no limit.

`BR_CLIENT_ADDRESS_HEADER` overrides the header name; an empty value turns the
header off. Outside Render the default is off. Name a header there only when
your own proxy is the sole network peer and always replaces that header. Do not
weaken the application's Origin, CSRF or host validation.

The Blueprint sets `BR_RETENTION_SWEEP_SECONDS=3600`. The optional sweep runs
only on the lease-holding instance, immediately at startup and hourly
afterward; sleeping free instances sweep only while awake.

The Blueprint deliberately configures one web instance and does not enable
autoscaling. The database lease is a single-service-process guard; additional
instances require a separate architecture and review.

## Cost and known caveats

The default Blueprint costs $0 on Render's free tiers. The free web service is
single-instance, sleeps after 15 minutes of inactivity, and has an
approximately 50-second-or-more cold start. A browser request simply waits
through the cold start; no retry is needed. The free PostgreSQL database for
this instance expires on `2026-10-20`, has no PITR or backups, and must be
upgraded or moved before that deadline using the
[backup and restore runbook](backup-restore.md). Prices and plan behavior are
provider-controlled; verify the current Render limits and lifecycle terms
before provisioning.

This is beta infrastructure, not production infrastructure.

## Upgrading later

For a continuously available service, upgrade the web service and database and
move migrations back to a separate pre-deploy command:

```yaml
services:
  - type: web
    name: blastradius
    plan: starter
    preDeployCommand: sh /app/scripts/container-entrypoint.sh migrate
databases:
  - name: blastradius-db
    plan: basic-256mb
```

With that variant, remove `dockerCommand` or restore the normal `serve` command
so migrations are not run on every serving-container start. Keep
`BR_AUTO_MIGRATE=false`.

The Render-managed internal database connection supplied by the Blueprint is not
configured as `sslmode=verify-full`. This is a known gap compared with
[environment-production.md](environment-production.md), which requires
certificate verification for a general production deployment. Treat the
Render connection's transport and trust model as an explicit platform caveat
and reassess it before handling higher-sensitivity data.

The exact Render Blueprint field behavior, generated-secret encoding and current
zero-downtime details were not independently verified against live Render
documentation in this repository. Confirm those provider-specific details,
current pricing and region availability in Render's documentation before
provisioning.
