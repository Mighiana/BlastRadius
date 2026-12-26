# Website without the backend: design for the owner's decision

Status: proposal, no code. Nothing here is built until the owner approves.
Read on `main` at `6f739e2`, 2026-12-26. Prices and limits are from the hosts' own
pages on that day; the links are at the end. Nothing was bought, registered or tried
on a real account.

## The problem

The free Render web service sleeps after 15 minutes without a visitor. The next
visitor waits about one minute (Render's number). In our own log, about 15 seconds
of that are our program; the rest is before our first log line and cannot be
changed by us. Faster imports (pull request #152) shorten only the first part.

Home, documentation, security, privacy and terms need no backend. The demo and
the pricing page ask the backend, but only for answers that are the same for
everybody (`/api/demo/...`, `/api/plans`). Only sign-in and the workspace need it.

**The database comes first.** The free PostgreSQL database expires on
2027-01-22 at 16:48 UTC (Render's rule: 30 days after it is created, then 14
days to upgrade before it is deleted). Nothing on this page helps when the
database is gone.

## What exists today

One service answers everything on one address (`BR_PUBLIC_URL`):

| Part | Where | Depends on the one address |
|---|---|---|
| Website files, page titles | `server/static.py` | Sets the page title and the content security policy per answer |
| Content security policy | `server/static.py` | `default-src 'self'`, `connect-src 'self'`: the page may only call its own address |
| Session cookie | `server/auth.py`, `app.py` | `HttpOnly`, `SameSite=Lax`, no domain: sent only to the address that set it |
| Protection of changes (CSRF) | `server/auth.py` | The `Origin` header must equal `BR_PUBLIC_URL`, plus a token header |
| Sign-in callbacks | `app.py`, `github_connect.py` | `BR_PUBLIC_URL` + `/api/auth/callback` and `/api/github/callback`, registered at the provider and in the GitHub App |
| Host check | `app.py` | Only the host name of `BR_PUBLIC_URL` is accepted |
| Demo | `/api/demo/...` | Computed by the engine when the image is built (`Dockerfile`, `demo-cache.json`); a start only loads the file into memory. The engine runs at a start only when the file is missing or does not fit |
| Plans on the pricing page | `/api/plans` (`web/src/pages/Billing.tsx`) | Read from the plan list in the code |
| Website calls | `web/src/api.ts` | Relative `/api/...`, `credentials: 'same-origin'` |

## The four ways

| | A. Today | B. Paid web service | C. Render static site + `/api` rewrite | D. Other free host with a small proxy |
|---|---|---|---|---|
| Monthly cost of the hosting | $0 | $7 (512 MB, less than 1 CPU) | $0 | $0 |
| Plus the database after 2027-01-22, in every column | $6 | $6 | $6 | $6 |
| **Real total a month** | **$6** | **$13** | **$6** | **$6** |
| First visit after a pause | about 1 minute | no pause | pages at once; sign-in waits about 1 minute | same as C |
| Code change | none | none | middle (below) | middle, plus the proxy |
| New account or service | no | no | no (same Render workspace) | yes |
| Address of the product | unchanged | unchanged | **changes once** (see below) | changes once |
| Open risk | none | none | the rewrite is not proven for sign-in | one more host that can fail |

The $6 is the smallest paid PostgreSQL (256 MB). It is needed in every column,
so B really costs $13 a month, not $7.

B is the only way that removes the pause for the workspace too, and it needs no
code. C and D remove it for visitors who only read. D is, for example, Cloudflare
Pages: static files are free without a request limit, and a function that passes
`/api` on counts against 100,000 free requests a day.

Two addresses without a rewrite (website on one `onrender.com` name, API on
another) are **not** a way: `onrender.com` is on the Public Suffix List, so the
two names are different sites for a browser. The `SameSite=Lax` cookie is not
sent with the website's calls. It would need `SameSite=None`, CORS with
credentials and a wider policy, and Safari and Firefox block such cookies anyway.

## The question: free static site and the present service on the same host?

**Cookies, CSRF and the policy: yes, if the rewrite passes everything on.** With a
rewrite of `/api/*` and `/health/*` to the web service, the browser sees one
address. The cookie stays first-party, `Origin` stays equal to `BR_PUBLIC_URL`,
`connect-src 'self'` stays true. No change to cookies or CSRF is needed.

**Not proven.** Render's page on rewrites says the destination may be "a full,
publicly accessible URL". Render's own tutorial says a static site "never proxies
traffic". One public project writes that it tested POST, request cookies and
`Set-Cookie` through such a rewrite in September 2026. We need all three, and
also an unchanged `Origin` header and the redirects of the sign-in. This must be tried once on a throw-away
static site before parts 4 to 6 are built (free, about half an hour, owner's account).

**The callback addresses: not unchanged.** Today's address
`blastradius-hulf.onrender.com` belongs to the web service. A static site gets
its own name. So either:

1. The static site gets a new `onrender.com` name and becomes `BR_PUBLIC_URL`.
   The callback is changed once at the sign-in provider and in the GitHub App
   (callback and setup address). The GitHub webhook can stay on the web
   service's address. Old links to the old name then show the web service,
   which should redirect to the new one.
2. An own domain is put on the static site. That costs the price of a domain
   (about $10 to $15 a year, bought by the owner) and is the same one change of
   the callbacks. It is the better moment for it if the name changes anyway.

## What would have to be built

Parts 1 to 3 need no new service and are useful on today's setup. Parts 4 to 6
are only for C.

**What parts 1 to 3 do not do:** while everything is on one sleeping service,
the very first page still waits about one minute, because the page itself comes
from that service. Parts 1 to 3 only make the pages independent of the API once
the files are there, which is the condition for C. The wait for the first page
goes away only with C, D or B.

1. **Demo and plans without the backend at run time.** The demo answers and the
   plan list are written to files by a script and committed, like the customer
   samples; a test fails when they differ from the engine's answer and from the
   plan list in the code. The landing page, the demo and the pricing page read
   these files. `/api/plans` stays for the signed-in pages.
2. **Pages that do not wait for `/api/me`.** Public pages show at once; the
   session call runs beside them. A real visitor's call wakes the service while
   he reads. No artificial traffic.
3. **A clear wait on sign-in.** While the service wakes, the rewrite may answer
   with Render's waiting page or an error instead of JSON. The website must show
   "The workspace is starting" and try again, not an error.
4. **Titles and policy without the server.** The build writes one HTML file per
   page with its title. The content security policy and the other security
   headers become header rules of the static site in `render.yaml`; the hash of
   the inline script is computed in the build and checked by a test.
5. **The web service accepts being behind the rewrite.** The host check must also
   accept the service's own name. The visitor's address for the request limits
   must come from the header the rewrite sets (`BR_CLIENT_ADDRESS_HEADER` exists).
   Which header that is has to be read in the same trial.
6. **`render.yaml`**: a second entry `runtime: static` with the build command,
   the rewrite rules and the headers. The web service keeps serving the website
   too, so that each step can be merged alone and taken back.

No database change. Rule for the rewrites: Render does not apply a rule when a
file exists at that path, and no rule can be set on the root; neither is in our way.

## What the trial must answer (before production code)

The only code the trial needs is one log line on a throw-away branch (see the
header row below). It is never merged.

The trial does not use the production service. That service accepts only the
host name in `BR_PUBLIC_URL` and builds both callbacks from it
(`server/app.py`), so a call through another name is refused, and changing the
setting would break the live site. The trial therefore needs three throw-away
things, all free and all removed afterwards:

- a second web service from the same code, plus one log line for the header row below, with `BR_PUBLIC_URL` set to the
  trial static site's address and its own session secret;
- its own empty PostgreSQL database (a free one; the production settings
  refuse anything else), never the production one;
- its own sign-in settings: a test client at the provider with the trial
  callback address. "Connect GitHub" needs a second, test GitHub App; without
  one, that row is answered by the sign-in redirects alone.

No production setting, callback address or database changes for the trial.

| Question | How |
|---|---|
| Does `POST` reach the service with body and headers? | `curl -X POST` through the static site |
| Do request cookies and `Set-Cookie` pass? | sign in through the static site |
| Do the redirects pass unchanged: the 302 to the provider before the callback, and the 303 after it? | the same sign-in, also "Connect GitHub" |
| Which `Host`, `Origin` and client-address header does the rewrite send to the service? | They must be seen at the trial service itself, behind the rewrite that the trial uses. A page elsewhere that sends headers back would show what the rewrite sends to that other address, which can differ (the `Host` above all). The service's request log cannot answer it either: it holds the method, the path, the status and the duration. So the trial service is built from a throw-away branch that differs from `main` in one thing: for requests to one path under `/api` it writes these three headers into its log, and the names (not the values) of all other headers. That branch is never merged and is deleted with the service. One `curl` through the static site before any sign-in, so no cookie and no secret is in that request. Write down: the `Host`, whether `Origin` is the static site's address, and which header holds the caller's address (and whether a value sent by the caller in that header is replaced or kept) |
| Does the service accept that `Host`? | `curl` one `GET /api/plans` through the static site, before any sign-in. The service accepts only the host name of `BR_PUBLIC_URL` and answers every other one with 400 "Invalid host header", before sign-in. The 400 alone does not say which name arrived; the row above does. If it was the service's own name, note it as its own result and stop, because every later row would fail for the same reason. Way C then needs either a host that can keep the name or a second accepted host name in the service, which is a code change and a new decision |
| Does the service accept that `Origin`? | one signed-in `POST` with the page's own `Origin` must not answer 403 `invalid_origin`; the same `POST` with another `Origin` must |
| Is the caller's address the one the limits count? | set `BR_CLIENT_ADDRESS_HEADER` on the trial service to the header found above; requests over the limit from one address get 429 while a second address is still served. If the header keeps a value sent by the caller, it must not be used |
| Does a signed-in change with the CSRF token work? | create a project, then sign out |
| What does a call get while the service sleeps, and after how long? | wait 15 minutes, then one call |
| Is there a time limit for a long call (a check runs up to 30 s)? | one upload check |

## Recommendation

In this order:

1. **The database**, before 2027-01-22: the paid one ($6 a month) or a move to
   another free database. The owner decides; `docs/backup-restore.md` describes
   how the data is carried over.
2. **Stay on A** while there are few visitors.
3. **Parts 1 to 3.** No new service, each one its own small pull request.
4. **The trial of C** on a throw-away static site and service. If all answers are good,
   parts 4 to 6. If not, stay on A; D only with the owner's yes to a new account.
5. **B** when there is money for it: $7 more a month, $13 in total. It solves
   more than C and needs no code.

## Owner's decisions

- [ ] The database before 2027-01-22: paid ($6 a month) or moved
- [ ] B now ($13 a month in total), or stay without paid service
- [ ] May the trial be done on the owner's Render account: a static site, a second
  web service and an empty database (all free, removed afterwards), and a test
  client at the sign-in provider
- [ ] New `onrender.com` name, or an own domain, for the one change of address
- [ ] D (new account at another host) allowed if the trial fails: yes or no

## Sources

- Free web services, sleep, free PostgreSQL: https://render.com/docs/free
- Prices: https://render.com/pricing
- Static sites: https://render.com/docs/static-sites
- Rewrites: https://render.com/docs/redirects-rewrites
- Headers: https://render.com/docs/static-site-headers
- "Never proxies traffic": https://render.com/tutorials/web-service-vs-static-site/the-hybrid-pattern
- The project that tested the rewrite: https://github.com/Ndet0/find-my-org/blob/main/render.yaml
- Public Suffix List: https://publicsuffix.org/list/public_suffix_list.dat
- Cloudflare Pages functions: https://developers.cloudflare.com/pages/functions/pricing/
