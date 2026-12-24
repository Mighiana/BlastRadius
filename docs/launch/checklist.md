# Before a public launch

Status on 24 December 2026. The [readiness report](../readiness.md) is older and
has the technical details.

## Blockers

| Item | Who decides | State |
|---|---|---|
| Product name, with a professional trademark check | Owner | Open |
| Licence of this repository | Owner | Open, see below |
| Terms, privacy and support pages checked by a lawyer, with a real contact | Owner | Open. The pages are templates |
| Paid database. The free one is reported to end on 22 January 2027 | Owner | Open |
| Daily encrypted backup outside the host, and a tested restore | Owner, then engineering | Tool in review, not installed |
| Alerts to a mailbox that somebody reads | Owner, then engineering | Open |
| GitHub App tried on a real installation by somebody outside the project | Owner | Open |
| First interviews and pilot results | Owner | Open |

Not blockers for a free beta: payments, SAML, more than one server.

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
