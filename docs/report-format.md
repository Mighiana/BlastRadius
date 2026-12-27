# Saved reports

Use CLI `--format json` stdout or `result.json` from `--report-dir`. A CLI input
error (exit 2) does not produce a usable analysis. Ignore extra fields.

## JSON fields for tools

All fields below are required. Only the two marked nullable fields can be null.
In the table, `phase` means either `before` or `after`.

| Field | Type | Meaning |
| --- | --- | --- |
| `decision`, `verdict` | string | Policy decision and engine verdict |
| `passed` | boolean | Decision did not block. Strict review can still exit 1. |
| `analysis_complete`, `change_analysis_complete` | boolean | Coverage of the whole analysis and of the change |
| `reviewed_elsewhere` | string array | The services outside AWS that the policy sends elsewhere, when the answer is SAFE only because of that. Both fields above are then `false`. Otherwise empty |
| `analysis.phase.complete`, `analysis.phase.paths_truncated` | boolean | Phase coverage and whether path search stopped early |
| `analysis.phase.path_work` | integer | Path search work |
| `score.before`, `score.after`, `score.delta` | integer | Scores from 0 to 100 and signed change |
| `risk_level.phase` | string | Risk category |
| `new_findings` | object array | Named exposures and removal findings introduced by this change |
| Finding `kind`, `resource` | string | Rule kind and declaring address. Empty address for all resources removed. |
| Finding `title`, `severity` | string | Display text and risk category |
| Finding `subject`, `scope` | string or null | Affected address or selector, and exposure details. Each is null when absent. |
| Finding `parties`, `grants` | string arrays | Reported parties and action patterns. Empty when unused. |
| `new_critical_paths`, `removed_critical_paths` | arrays of string arrays | Ordered display labels for each route |
| `new_critical_path_details`, `removed_critical_path_details` | object arrays | One entry per display path in matching order |
| Path detail `nodes` | string array | Canonical addresses in traversal order |
| Finding or path detail `id` | string | Versioned identity |
| `new_public_ingress` | array | Separate network policy evidence |
| `places_to_look` | object array | Edited parts that nothing settled, most important first. Empty for a saved plan and when no gap asks for a review |
| Place `address`, `text` | string | The part, and what changed there in a few words |
| Place `topic` | string | What it is about: `permissions`, `network`, `data`, `what runs`, `module that is not read`, `other AWS parts`, `Terraform setup`, `files` or `not AWS`. No level of danger. Missing in results stored before it existed |
| Place `change` | string | `new`, `removed`, `changed`, `reads`, `file`, `values`, `twice`, `used` or `unread` (a file of a module that is not read) |
| Place `settings`, `through` | string arrays | Changed settings, and the variables or locals they changed through |
| Place `detail`, `provider`, `source_file` | string | Old and new version, the service when it is not AWS, and the file. Empty when unknown |
| Place `copies` | integer | In how many copies of a local module it changed the same way, usually 1 |
| `coverage_diagnostics` | object array | Coverage gaps across both phases |
| Diagnostic `phase`, `code`, `severity`, `message` | string | Side, diagnostic kind, level and explanation |
| Diagnostic `resource`, `attribute`, `source_file` | string | Affected location, empty when unknown |
| Diagnostic `blocks_analysis`, `inherited` | boolean | Affects completeness and whether the gap was inherited |

IDs use `br1-` and the first 24 hex digits of SHA-256 over compact JSON.
Finding identity uses kind, resource, subject, scope, sorted parties and sorted
grants. Restricted scopes also sort their party list. Path identity uses the
ordered nodes. Each hash includes its category. Wording, severity, file and
line are excluded. Keep repeated IDs as separate entries.

The engine reports one public database setting per database and administrator
access per resource. Individual database listeners, administrator statements
and attachment recipients cannot be distinguished within those findings.
`all_resources_removed` represents the whole change.

## Compare two changes against the same baseline

```sh
python -m blastradius.report_compare examples/customer/output/baseline/result.json examples/customer/output/risky/result.json
```

Use `--format json` for tools. `before` and `after` quote the old and new
reports' decisions and candidate scores (`score.after`). `findings` and
`critical_paths` each contain `new`, `resolved` and `still_present` arrays.
These compare the two reports' introduced items. They exclude removed paths
and separate ingress evidence. They cannot show pre-existing exposures absent
from both reports. `coverage_gaps` has `new` and `resolved` arrays matched by
phase, code, resource and attribute. A `warning` appears for incomplete
analysis because “resolved” may only mean “no longer visible”.

Exit 0 means no new finding or critical path. Exit 1 means at least one new
item of either kind. Coverage gaps alone do not change the exit code. Exit 2
means invalid input or usage. The comparison makes no deployment decision.
Use regular, non-symlink files up to 4 MiB each. Regenerate older reports
without IDs. Display labels and titles cannot recover the missing identity.

## Local pre-commit hook

Tried on Linux with Git: it stops a commit that opens SSH and allows a
commit that adds a comment.

Save this as an executable `.git/hooks/pre-commit` in a repository with
`infra/` and a saved `reports/previous.json` from the same baseline. This
compares the working directory, including unstaged edits, against the
`infra/` tree in HEAD. It requires an existing commit and a POSIX shell.

```sh
#!/bin/sh
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git archive HEAD infra > "$tmp/base.tar"
tar -xf "$tmp/base.tar" -C "$tmp"
python -m blastradius.cli --before "$tmp/infra" --after infra --format json > "$tmp/current.json" || {
    status=$?
    [ "$status" -eq 1 ] || exit "$status"
}
python -m blastradius.report_compare reports/previous.json "$tmp/current.json"
```

## SARIF and VS Code (untested)

SARIF `version` is the string `2.1.0`. The single object in `runs` includes
`tool.driver` with string `name` and `version` and a `rules` array. Run
`properties` includes strings `decision` and `verdict` and booleans `analysisComplete`,
`changeAnalysisComplete` and `pathsTruncated`. Each object in `results`
has strings `ruleId`, `level` and `message.text`, integer `ruleIndex` and
an object `properties`. Locations may be absent. Existing SARIF partial
fingerprints use their own schemes. They do not contain the JSON IDs.

With the Microsoft SARIF Viewer extension installed, run these commands
from the project root. The first command is expected to exit 1.

```sh
python -m blastradius.cli --before examples/safe --after examples/vulnerable --format sarif > change.sarif
code change.sarif
```
