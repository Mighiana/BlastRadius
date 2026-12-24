# Preview a policy change

Compare two [policies](policy.md) on the same local Terraform changes before
activating either one. The command reads local files only. It makes no network
requests and writes no files.

From the repository root, try the bundled SSH change.

```bash
python -m blastradius.policy_preview \
  --proposed examples/customer/policy.yml \
  --change ssh examples/safe examples/vulnerable
```

Both gates block the new path to customer data. The proposed policy also
blocks public admin ports on their own. The summary counts one unchanged
decision and the command exits 0.

Omit `--current` to use the default gate without discovering a policy file.
To compare two files, add `--current current.yml`. Repeat
`--change NAME BEFORE AFTER` for up to 50 changes. Supply local directories
or files directly. The Git setting `terraform_dir` does not redirect these
paths. Use `--format json` for a single JSON report.

The report lists changed settings and both decisions with their reasons.
New approvals come first, followed by changes that drop from block to review.
Both show remaining critical paths and findings. The summary counts changed
decisions by their new outcome. Check the completeness flag even for approvals.
An unchanged gap in coverage can still allow approval under a non-strict policy.

| Exit | Meaning |
| --- | --- |
| 0 | No decision became looser. Some changes may still be blocked. |
| 3 | At least one decision became looser, including block to review. |
| 2 | Invalid arguments, invalid policy or an input that could not be evaluated. |

Input errors take precedence over exit 3. Missing or invalid Terraform inputs
and pairs with nothing to analyse appear as **not evaluated** with a reason.
Other changes in the batch still get results.

The policy format does not support resource exclusions, custom severities
or organisation rules. Trusted organisation IDs apply only to supported
trust findings.
