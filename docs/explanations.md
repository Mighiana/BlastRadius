# Plain explanations

Read a saved BlastRadius JSON result as short sentences. The command works
offline and does not run the analysis again.

From the repository root, compare the two bundled examples.

```sh
python -m blastradius.cli --before examples/safe --after examples/vulnerable --format json > result.json
python -m blastradius.evidence_text result.json
```

The first command exits with code 1 because the change is blocked. The second
prints the technical explanation by default. Here is the part about the new finding.

```text
An administration port is open to the internet.
SSH access is open to the whole internet on aws_security_group.web
Check which addresses need access to the port.
```

For a shorter explanation, run the same command with `--style summary`.

```sh
python -m blastradius.evidence_text result.json --style summary
```

The same finding appears in plain language.

```text
An administration port is open to the internet.
Check which addresses need access to the port.
```

The summary has at most eight statements. Its first three cover the scope,
decision and next action without Terraform addresses. New critical routes and
the most serious findings come next. When findings are left out or repeated, it
says how many there are in all. Use `--style technical`
for the full list of findings, names and evidence.

Use `-` for standard input. The default format is `text`.

```sh
python -m blastradius.evidence_text - --format markdown < result.json
python -m blastradius.evidence_text result.json --format json
```

Markdown puts each sentence in a code span. Names lose control characters
and are limited to 100 characters. Policy notes and diagnostic messages allow up to 500
characters each. Markdown also replaces characters that
could end the span, start a mention or form an HTML tag.

## Statement format

JSON gives the same ordered list as
`blastradius.evidence_text.explain(payload, style="technical")` or
`explain(payload, style="summary")` for the selected style.
The default is `technical`. Any other style raises `ValueError` in Python.

Each statement has a `kind`, a `sentence` and a list of JSON `pointers` into the result.
Its `role` is `changed`, `reason`, `evidence`, `uncertain`, `action` or `result`.
Statements about one finding also have a `finding` field with its zero-based
index in `new_findings`. Unknown kinds show only the recorded title and detail.

For example, the score sentence cites `/score/before` and `/score/after`.
The explanation command exits with 0 on success and 2 for invalid input.

## Limits

The result needs a decision and an `analysis_complete` flag. Missing optional
evidence is skipped. An incomplete analysis is flagged first. REVIEW REQUIRED
calls for a human check. SAFE TO MERGE applies only to the checks described
in the [reports guide](reports.md). When analysis is incomplete, SAFE TO MERGE
applies to this change only. Other parts were not analyzed.

The fix statement quotes the recorded summary. Only a status of `verified`
labels a fix verified. A partial or unresolved fix needs further checks.
The original decision still describes the submitted change.

The technical explanation shows up to ten distinct coverage diagnostics, with their
recorded messages and resource names when available. Matching entries from
before and after appear once. Unknown values and assumed variable defaults are flagged. A count gives the number of remaining gaps.

All-traffic rules say “on all ports”. If the evidence cannot establish a port
or range, the sentence still names the target and source address range.

A route shows what the analysis connected. It cannot establish who used it,
what happened to data or why someone made the change. The explanation does
not verify the original result or fill gaps in it.
