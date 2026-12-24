# Plain explanations

Read a saved BlastRadius JSON result as short sentences. The command works
offline and does not run the analysis again.

From the repository root, compare the two bundled examples.

```sh
python -m blastradius.cli --before examples/safe --after examples/vulnerable --format json > result.json
python -m blastradius.evidence_text result.json
```

The first command exits with code 1 because the change is blocked. The second
prints the explanation, starting with these lines.

```text
The analysis finished within its documented coverage.
The decision is BLOCK CHANGE.
The score was 100 before and 20 after.
The analysis found a new critical route through Internet → Web SG → Web Server → App Role → Customer Data → Sensitive Data.
aws_security_group.web allows connections from 0.0.0.0/0 (any address on the internet) on port 22.
```

Use `-` for standard input. The default format is `text`.

```sh
python -m blastradius.evidence_text - --format markdown < result.json
python -m blastradius.evidence_text result.json --format json
```

Markdown puts each sentence in a code span. Names lose control characters
and are limited to 100 characters. Policy notes and diagnostic messages allow up to 500
characters each. Markdown also replaces characters that
could end the span, start a mention or form an HTML tag.

JSON gives the same ordered list as `blastradius.evidence_text.explain(payload)`.
Each entry has a `kind`, a `sentence` and `pointers` into the original result.
For example, the score sentence cites `/score/before` and `/score/after`.
The explanation command exits with 0 on success and 2 for invalid input.

## Limits

The result needs a decision and an `analysis_complete` flag. Missing optional
evidence is skipped. An incomplete analysis is flagged first. REVIEW REQUIRED
calls for a human check. SAFE TO MERGE applies only to the checks described
in the [reports guide](reports.md). When analysis is incomplete, SAFE TO MERGE
applies to this change only. Other parts were not analyzed.

The explanation shows up to ten distinct blocking coverage gaps, with their
recorded messages and resource names when available. Matching entries from
before and after appear once. A count gives the number of remaining gaps.

All-traffic rules say “on all ports”. If the evidence cannot establish a port
or range, the sentence still names the target and source address range.

A route shows what the analysis connected. It cannot establish who used it,
what happened to data or why someone made the change. The explanation does
not verify the original result or fill gaps in it.
