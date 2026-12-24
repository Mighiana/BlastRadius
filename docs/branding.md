# Product name and brand

The name, tagline, page title, description and logo that people see come from one file,
`blastradius/brand.json`. The website reads it when it is built, the reports when they run.

| Field | Shown in |
|---|---|
| `name`, `logo` | Navigation, footer, browser tab |
| `name` | Reports, pull request comments, demo and page texts |
| `stage` | Label next to the name |
| `tagline`, `headline`, `description` | Footer, page title, search results |

`logo` is an SVG path under `web/public` or a `data:image/svg+xml` address.

## Try another name

A preview changes only the website on your machine and nothing in the repository.

```sh
cd web
BRAND_PREVIEW=example npm run dev
```

Previews are in `web/brand-previews`. Git ignores every file there except the example, so that
a candidate name does not become public by accident. Without `BRAND_PREVIEW` the normal brand is used.
Never set it in a real deployment.

## Names that stay

These are used by other systems. They do not follow `brand.json`, and
`tests/test_brand.py` checks this.

- Python package `blastradius`, the commands `blastradius`, `blastradius-comment`, `blastradius-mcp`
- Settings that start with `BR_` or `BLASTRADIUS_`, and the policy file `blastradius.yml`
- The GitHub check name `BlastRadius`, which customers can require in branch protection
- The hidden marker in pull request comments, the SARIF tool name, JSON fields
- Database names, GitHub addresses, the MCP server name

## Checklist for a permanent new name

Nothing here is done yet. Each step needs the owner's decision.

Before the change
- [ ] Trademark search by a professional for the EU, UK and US, software classes 9 and 42
- [ ] Domain, GitHub organization, PyPI and npm names registered by the owner
- [ ] New logo and favicon

The visible name
- [ ] Change `blastradius/brand.json`, then run `python scripts/generate_customer_samples.py`
- [ ] Texts that still contain the old name: `blastradius/evidence_text.py`, `blastradius/gitsource.py`,
      `blastradius/security/verify_fix.py`, messages in `blastradius/server/github_publish.py`
- [ ] README, pages in `docs`, screenshots, texts in `docs/launch`
- [ ] Legal pages: name of the service and of the operator

Addresses and accounts
- [ ] New domain at the host. Keep the old address with a redirect.
- [ ] Update the allowed hosts, the public address setting and the sign-in callback together
- [ ] GitHub App: name, homepage, callback and webhook address. Installations stay valid.
- [ ] GitHub repository: old links redirect until somebody reuses the old name. Update the workflow
      files, because the Action installs from the repository address.

Technical names, only if really needed, each with a period where old and new both work
- [ ] New command names next to the old ones
- [ ] New package name on PyPI. `blastradius` there belongs to another project.
- [ ] New GitHub check name: customers must change their branch protection first. Otherwise
      pull requests wait for a check that never comes.

Afterwards
- [ ] Sign in, upload, GitHub check, comment and reports tested on the live site
- [ ] Customers informed before the change
