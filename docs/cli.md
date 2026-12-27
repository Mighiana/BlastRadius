# CLI and repository policy

Run these from the checkout after `make install-core`; activate `.venv` first.

| Input | Example |
|---|---|
| Safe comparison | `blastradius --before examples/safe --after examples/safe` |
| Blocking comparison | `blastradius --before examples/safe --after examples/vulnerable` |
| Git snapshots | `blastradius --repo /path/to/repo --base main --head feature/change --terraform-dir infra` |
| Existing plan JSON | `blastradius --plan examples/plans/ssh_open_plan.json` |

Git mode resolves refs to SHAs, reads snapshots without switching the working
tree, and ignores uncommitted changes. Choose one Terraform root. Multiple roots
without a selector, missing inputs and malformed policy are errors, not passes.
The baseline does not recursively execute module/provider code.

For a plan already generated in a trusted environment,
`terraform show -json plan.out` produces JSON. This can expose secret values.
Do not generate plans from untrusted PRs inside privileged workflows.

### Files and a saved plan together

With `--repo` or `--github-action`, `--plan` adds a saved plan to the check of the
Terraform files. The plan shows what modules, variables, `count` and `for_each`
really create.

| Terraform files | Saved plan | Result |
|---|---|---|
| BLOCK | anything | BLOCK |
| anything | BLOCK | BLOCK |
| REVIEW because of a finding | SAFE | REVIEW |
| REVIEW only because something could not be read | SAFE | SAFE |
| SAFE | REVIEW | REVIEW |

A plan is made by running the code of the change, so it can add a finding but never
remove one. Someone who can change that code can also influence the plan: it is not
independent proof, and a SAFE result still needs a normal code review.

* The plan must declare the same resources and modules as the files at the head commit.
  Otherwise the check ends with exit 2. Values inside them are not compared.
* A plan does not show a new `region` of the provider: with `-refresh=false` every resource stays `no-op`.
  Only the files show it, so check such a change with `--repo` and `--plan` together.
* A plan that Terraform reports as failed is refused. A plan made with `-target` needs review.
* With `--github-action`, a missing plan file is not an error: the files are checked alone and
  the report says so. Pull requests from forks usually have no plan.
* `result.json` lists both results under `checked`. The report also names what the other side found.

`terraform show -json` prints secrets in plain text. Remove them before the plan leaves
the job that made it:

```bash
terraform show -json tfplan | python -I -m blastradius.plan_export --output plan.json
```

The reduced plan keeps addresses, actions, references and only the settings that the
checks read, such as network ranges, policies, names and tags. Settings that Terraform
marks as sensitive are left out, and the result then needs review. A secret written
directly into a policy, name or tag without that mark is kept. The analysis result is the same
as for the full plan.

## Reports and exit codes

```bash
blastradius --before examples/safe --after examples/vulnerable --format json
blastradius --before examples/safe --after examples/vulnerable --format sarif
blastradius --before examples/safe --after examples/vulnerable --report-dir reports
```

These intentionally exit **1** for the risky change. Exit **0** passes the
configured gate, including REVIEW unless `--fail-on-review` is set.
Exit **2** means invalid/incomplete analysis. Preserve nonzero exits in CI.
A failed report must never be represented as zero findings.

`--report-dir` emits `report.md`, `summary.md`, `result.json` and `results.sarif`
from one analysis. `--comment-file` only writes a file. The
`blastradius-comment` publisher performs real GitHub writes and needs separate
approval for live acceptance testing.

SARIF rules are `BR001` (critical path), `BR002` (noncritical exposure) and
`BR003` (blocking gate). Known files/addresses are emitted without invented lines.
JSON/SARIF stdout is one parseable document. Inspect coverage warnings.

For a BLOCK or REVIEW in directory or Git mode, BlastRadius checks any
generated patch on a temporary copy. Your files, decision, score and exit code
stay unchanged. It also checks newly disabled S3 safeguards on SAFE changes.
Plan inputs skip this check. Review every patch before using it.

| Setting | Proposed change |
| --- | --- |
| Inline SSH or RDP ingress | Restore the earlier ranges of the same rule. Without them, remove the public ranges; if none is left, use the example `10.0.0.0/24`, which you must replace with your own range. |
| Public bucket ACLs | Make the ACL private. |
| Standalone SSH or RDP rules | Restore earlier IPv4 or IPv6 ranges. A single public range can be removed if another source stays. |
| RDS instances, RDS cluster instances and Redshift clusters | Restore `publicly_accessible = false`. |
| S3 public access blocks | Restore any of the four flags changed from `true` to `false`. |
| Lambda function URLs | Restore `authorization_type = "AWS_IAM"`. URL coverage remains incomplete. |
| API Gateway routes, IAM permissions, role trust, KMS and SNS policies | Guidance only. Check principals, actions, resources and conditions. |

Restoration requires a new finding and an earlier safe literal on the same
resource and setting. Duplicate addresses, repeated or dynamic blocks, heredocs
and expressions can make an edit ambiguous. Review those settings manually.

## Repository policy

```yaml
version: 1
terraform_dir: infra
gate:
  block_new_critical_paths: true
  block_new_sensitive_exposure: true
  block_public_admin_ports: true
  strict_coverage: false   # true: REVIEW whenever anything is outside coverage, even unchanged parts
allowed:
  public_https: true
thresholds:
  minimum_security_score: 70
trust:
  own_accounts: ["123456789012"]
  trusted_accounts: ["111122223333"]
  trusted_organizations: ["o-abcdef1234"]
reviewed_elsewhere:
  services: [fastly, datadog]
network:
  block_public_ipv4_prefix: 8
  review_public_ipv4_prefix: 23
  block_public_ipv6_prefix: 16
  review_public_ipv6_prefix: 47
  trusted_cidrs: ["203.0.113.0/24"]
```

`reviewed_elsewhere.services` defaults to an empty list. Use it only when another
team or tool reviews those services. List up to 20 lower-case provider prefixes
(the part before the first underscore, as in `fastly_service`). AWS, AWSCC and
helpers such as `local`, `external` and `http` are excluded. Git checks use the
base policy, so adding this rule cannot approve its own change.

Changes to those resources and data sources can qualify even when only a
local or variable they use changed. A shared input that also reaches AWS,
a module or an output still requires review. [The places to look at](coverage.md#the-places-to-look-at) explains
when review is still required. The rule leaves findings, network limits, score
thresholds and blocks intact. `gate.strict_coverage: true` takes precedence.

`trust` lists the accounts and organizations an IAM role may name without
needing review; see [role trust](coverage.md#iam-role-trust). A role that names
your own account root needs review until the account is in `own_accounts`.
The same holds for a KMS key or SNS topic policy: a new key that names a literal
account root gives REVIEW until the account is listed. This is intended.

`network` sets when a new public range in a security group blocks or needs
review. A prefix `p` means at least 2^(32-p) IPv4 or 2^(128-p) IPv6 **new
public addresses** on one port, counted after merging every rule of the group
that covers that port. Private and reserved space is not counted, and a range
that is narrowed or only rewritten is not new.

| Setting | Allowed | Default |
|---|---|---|
| `block_public_ipv4_prefix` | 8 to 32 | 8 |
| `review_public_ipv4_prefix` | 8 to 32, or `null` for no review | 23 (512 addresses) |
| `block_public_ipv6_prefix` | 16 to 128 | 16 |
| `review_public_ipv6_prefix` | 16 to 128, or `null` | 47 |
| `trusted_cidrs` | up to 200 ranges, IPv4 no wider than `/16`, IPv6 no wider than `/32` | `[]` |

The block limits can only be made stricter than `/8` and `/16`, never looser. A
review prefix smaller than its block prefix is rejected, and so is an unknown
key. `trusted_cidrs` are taken out of the review count only, never the block
count.

| New public range | Result |
|---|---|
| at or above the block limit, and the group reaches sensitive data | BLOCK, if `block_new_sensitive_exposure` |
| at or above the block limit on SSH, RDP or all ports | BLOCK if `block_public_admin_ports`, otherwise REVIEW |
| at or above the review limit on SSH, RDP or all ports | REVIEW |
| at or above the review limit, and the group reaches sensitive data | REVIEW |
| below the review limit, or another port on a group that reaches nothing sensitive | a note, no effect |

A range is new when the earlier version of the group did not allow it. All of a
group's public ranges are also new when the group reaches sensitive data after
the change and did not before, for example when its server gets an instance
profile or the group is attached to another server. An ICMP rule counts for the
whole protocol, whatever its type and code.

With the defaults one new `/24` office range stays SAFE and two adjacent `/24`
ranges need review. These limits never change the attack graph or the score,
which still use the fixed `/8` and `/16` limits. JSON output lists the ranges in
`new_public_ingress` and the limits in effect in `network_policy`; SARIF uses
rule `BR006`.

Confirm schema changes against `blastradius/policy.py` and its tests.
Policy does not remove edges, hide findings or change scores. Public HTTPS is
not an exemption for a critical path through that listener.

No policy retains the legacy context-aware decision: new critical paths and
sensitive exposure block; other new exposure requires review. An explicit policy
enables standalone public-admin-port blocking by default. A minimum score checks
the absolute candidate score.

Git input trusts only the base commit's repository-root `blastradius.yml`, unless
an operator explicitly supplies `--policy` as a trusted override. Directory mode
checks BEFORE then the working directory; plan mode checks the plan's parent
then the working directory. Protect policy edits with review and branch protection.

## Private inputs

Run private inputs locally or in controlled CI. Terraform plans, source evidence
and graph reports can contain secrets or reveal internal topology.
Set report retention appropriate to repository access.
See [coverage priorities](roadmap.md) and [data lifecycle](data-lifecycle.md).
