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

Home, documentation, pricing, security, privacy and terms need no backend. The
demo needs only results that never change. Only sign-in and the workspace do.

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
| Demo | `/api/demo/...` | Computed by the engine at each start, then served from memory |
| Website calls | `web/src/api.ts` | Relative `/api/...`, `credentials: 'same-origin'` |

## The four ways

| | A. Today | B. Paid web service | C. Render static site + `/api` rewrite | D. Other free host with a small proxy |
|---|---|---|---|---|
| Monthly cost | $0 | $7 (512 MB, less than 1 CPU) | $0 | $0 |
| First visit after a pause | about 1 minute | no pause | pages at once; sign-in waits about 1 minute | same as C |
| Code change | none | none | middle (below) | middle, plus the proxy |
| New account or service | no | no | no (same Render workspace) | yes |
| Address of the product | unchanged | unchanged | **changes once** (see below) | changes once |
| Open risk | none | none | the rewrite is not proven for sign-in | one more host that can fail |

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
also the 303 answers of the callbacks. This must be tried once on a throw-away
static site before anything is built (free, about half an hour, owner's account).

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

## What would have to be built for C

1. **Demo without the engine at run time.** The demo answers are written to files
   by a script and committed, like the customer samples; a test fails when they
   differ from the engine's answer. The website reads these files.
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

## What the trial must answer (before any code)

| Question | How |
|---|---|
| Does `POST` reach the service with body and headers? | `curl -X POST` through the static site |
| Do request cookies and `Set-Cookie` pass? | sign in through the static site |
| Does a 303 from a callback pass unchanged? | the same sign-in |
| Which `Host` and which client-address header arrive? | one request, read in the service's log |
| What does a call get while the service sleeps, and after how long? | wait 15 minutes, then one call |
| Is there a time limit for a long call (a check runs up to 30 s)? | one upload check |

## Recommendation

1. If $7 a month is acceptable at any point, **B**: it solves more than C and
   costs no work.
2. Without paid service: do the trial. If all six answers are good, build **C**
   in the order 1, 2, 3 (useful even without a static site), then 4 to 6.
3. If the trial fails, build only 1 to 3 and stay on A; D only with the owner's
   yes to a new account.

Separate from this page, found while reading: Render's page says a free
PostgreSQL database expires 30 days after it is created. The smallest paid one
is $6 a month.

## Owner's decisions

- [ ] B now, or stay without paid service
- [ ] May the trial be done on the owner's Render account (free, removed afterwards)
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
