# Before a public launch

Status on 25 December 2026. The [readiness report](../readiness.md) is from
September and is kept as a record of the tests at that time.

## Blockers

| Item | Who decides | State |
|---|---|---|
| Product name, with a professional trademark check | Owner | Open |
| Licence of this repository | Owner | Open, see below |
| Terms, privacy and support pages checked by a lawyer, with a real contact | Owner | Open. The pages are templates |
| Paid database. The free one is reported to end on 22 January 2027 | Owner | Open |
| Daily encrypted backup outside the host, and a tested restore | Owner, then engineering | The tool is ready and a restore was tested on a disposable database. No place, key holder or schedule is chosen, so no backup runs yet |
| Alerts to a mailbox that somebody reads | Owner, then engineering | The service can report problems, but no mailbox is chosen, so nobody is told |
| GitHub App set up on the live site | Owner | Done on 25 December 2026. A personal account and an organization were connected |
| GitHub App and plan check tried in a real repository and AWS account by somebody outside the project | Owner | Open. Tested so far with real Terraform against a local AWS stand-in |
| First interviews and pilot results | Owner | Open |

Not blockers for a free beta: payments, SAML, more than one server.

A free beta with a few known testers needs only the paid database, the backup, the
alerts and a real contact address. Everything in the table is needed before anybody pays.

## What to tell the first testers

- "Safe" means that no modeled problem was found, not that the change is secure.
- The plan check gives the clearest answers. Checks of Terraform files alone ask for
  review more often, for example in every project with a load balancer.
- A type of resource that the tool does not read asks for review when the change can
  reach it. The [coverage page](../coverage.md) lists what is read.

## Licence

There is no licence file. The code is public, but nobody else has permission to
use, change or share it. The README tells people to install it, so this needs an
answer before a launch.

| Choice | Effect |
|---|---|
| Permissive open source (MIT, Apache 2.0) | Easiest to adopt. Others may also sell it |
| Copyleft open source (AGPL 3.0) | Others who offer it as a service must publish their changes. Some companies avoid it |
| Source available (for example BUSL) | Limits competing services. It is not open source, and must not be called that |
| No licence, private repository | Full control. The GitHub Action and local use need another way of delivery |

- [ ] Choose a licence, with legal advice if the product will be sold
- [ ] Confirm that all contributors, including output from AI tools, may be published under it
- [ ] Add `LICENSE`, the licence field in `pyproject.toml` and a short note in the README
- [ ] Add a page with the licences of the included packages

Included packages, read from their metadata on 24 December 2026. This is a list,
not legal advice:

| Licence | Packages |
|---|---|
| MIT, BSD, ISC, PSF, Apache 2.0 | Nearly all Python and website packages |
| LGPL 3.0 | `psycopg`, the PostgreSQL driver. Used unchanged as a separate package |
| MPL 2.0 | `certifi` |
| OFL 1.1 | The two website fonts |

Not checked: packages of the container images, the `mcp` package and the old
Streamlit demo.

## On launch day

- [ ] Website, demo and sign-in opened by hand on a phone and a computer
- [ ] Demo loads without a long wait
- [ ] Every claim on the website matches [coverage](../coverage.md) and [limitations](../limitations.md)
- [ ] No customer names, numbers or logos without written permission
- [ ] Somebody answers messages for the first two days
