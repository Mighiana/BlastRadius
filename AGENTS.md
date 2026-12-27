# BlastRadius - working notes

The product name that people see is Planrim. It comes from `blastradius/brand.json`. Technical names stay
`blastradius`; `docs/branding.md` lists them.

## Commands

```bash
pip install ".[ui,dev]"          # setup (Python 3.11+; verified on 3.14)
streamlit run app.py              # dashboard (http://localhost:8501)
python -m pytest                 # all tests (must be green before any commit)

python -m blastradius.cli --before examples/safe --after examples/vulnerable
# exit 0 = no critical regression, 1 = BLOCK CHANGE, 2 = usage error
```

## Verification expectations

The demo depends on these invariants; `tests/` enforces them:

* `examples/safe/` → 0 critical attack paths, risk `LOW`, score 100
* `examples/vulnerable/` → exactly 1 critical path
  `INTERNET → aws_security_group.web → aws_instance.web_server → aws_iam_role.app →
  aws_s3_bucket.customer_data → sensitive_data.customer_data`, risk `CRITICAL`
* The two files differ by **exactly one line** (the SSH ingress CIDR, line 28) -
  `test_demo_configs_differ_by_exactly_one_line` asserts this literally
* `compare(safe, vulnerable)` → `Verdict.REGRESSION`, `Decision.BLOCK`
* Remediating `examples/vulnerable/` restores score 100 and `Decision.SAFE`
* All three bundled scenarios start from a clean baseline and end in `BLOCK`
* The simulated risky change must produce results identical to the committed
  `examples/vulnerable/` config (`test_simulation_produces_the_same_result...`)

`tests/test_app_smoke.py` runs `app.py` headlessly via `streamlit.testing.v1.AppTest`,
including the full click path (restore → simulate → remediate). Run it after any UI
change.

## Gotchas

* `python-hcl2` v8 keeps surrounding quotes on strings, returns heredocs as
  `<<MARKER\n...\nMARKER`, and wraps references as `${aws_x.y.z}`. All of this is
  normalized in `blastradius/parser/terraform_parser.py`; don't bypass it.
* IAM policies may be heredoc JSON, literal JSON, or `jsonencode({...})` with
  literals and AWS resource references. `blastradius/parser/expression.py` is a
  bounded allowlist reader (no eval, no Terraform); anything else (vars, locals,
  functions, operators) must surface `IAM_POLICY_EXPRESSION_UNRESOLVED` / REVIEW.
* The package is `blastradius/` rather than top-level `parser/` to avoid shadowing
  stdlib module names.
* Streamlit forbids writing to a widget's `session_state` key after that widget is
  created - use `queue_scenario()` in `app.py`, which stages the change and reruns.
* PyVis graphs use pinned coordinates with `physics: false` so the demo layout is
  identical on every run. Keep it that way. Off-path nodes are dimmed by emitting
  `rgba()` backgrounds; note that pyvis's own JS template also contains `rgba(`,
  so tests must assert a specific faded colour, not the substring.
* `.streamlit/config.toml` pins a dark theme. The CSS assumes dark; without the
  pin, light-theme users get unreadable pale text.
* Local modules are put in place of their calls in `blastradius/parser/local_modules.py`.
  Inside the engine their resources have short alias names (`aws_x.m_<hash>`); the real
  address comes back through `config.aliases`. `graph.graph["blocks"]` keeps the short names
  on purpose. A call that cannot be replaced exactly must stay `UNEXPANDED_MODULE`.
* **Terraform edits live in one place**: `blastradius/security/hcl_edit.py`.
  Simulation widens a CIDR, remediation narrows it, and both must only touch
  `ingress` blocks that reach an admin port (22/3389). Rewriting a public 443
  listener would cause an outage - `test_remediation_does_not_touch_a_public_443_listener`
  guards this.
* The CLI reconfigures stdout to UTF-8: the PR report contains emoji and a Windows
  cp1252 console raises `UnicodeEncodeError` otherwise.
* Runtime-generated Terraform goes to `examples/generated_fix/` (remediation) and
  `.blastradius_sim/` (simulator). Both are gitignored.

## Product input / CI verification

```bash
python -m pytest -o addopts='' -q
python -m blastradius.cli --repo /path/to/repo --base main --head feature/network-change --terraform-dir infra --format json
python -m blastradius.cli --plan examples/plans/ssh_open_plan.json --format sarif
```

* Git extraction uses resolved SHAs and temporary snapshots, never checkout of
  the developer's working tree. Tests preserve dirty files and branch state.
* Git policy is read from the base commit, not candidate policy or working tree.
  `--policy` is an explicit trusted override. Invalid policies return exit 2.
* No-file policy preserves legacy behavior. Explicit policy enables standalone
  public SSH/RDP blocking; public HTTPS never exempts a critical path.
* JSON and SARIF stdout must be a single parseable document. Do not prefix it
  with diagnostics. Git SARIF filenames must not leak temporary snapshot paths.
* Candidate plan configuration references must never rewrite prior-state links.
  Module/indexed plan resources get a short alias while rules run and their full
  address again in the finished graph (`parser/plan_addresses.py`); never print an
  alias. `[each.key]` in an unknown value is not proof of a link. Plan mode is
  currently CLI-only.
* SARIF includes logical resource addresses and known files, not guessed lines.
* Tests must set Git author identity per command (`git -c`), not via git config.
* Internal repo CI runs the base-revision analyzer. The external example installs
  a reviewed upstream commit into a venv and uses isolated Python from runner.temp;
  only the target repo's base is checked out, and candidate objects are read as data.
* Demo Mode removes advanced widgets. Preserve before/after session state when
  hiding those widgets; test toggling back after remediation.

## Replay and workspace limits

* `python -m blastradius.cli replay --repo PATH` (`blastradius/replay.py`) runs the Git check on merged
  changes. It reads local Git objects only. A file that cannot be parsed while looking for folders must
  never stop the check of another folder. Guide: `docs/replay.md`, workflow: `docs/github-replay.yml`.
* Plans are in `blastradius/server/plans.py`. Starter has the code `pro`. The monthly limit counts changes: a
  pull request once a month, again after 20 checks (`already_counted` in `server/quotas.py`), an upload each time.
  A GitHub run that was refused for the limit keeps `analysis_quota_exceeded` as its error: that is how it is
  known that it did not count.
* `BR_MORE_CHECKS=<workspace id>=100` sets the limit of one workspace to 100 changes a month, if its plan
  has fewer. Deleting stored checks
  gives none back. A value that cannot be read stops the start of the service.

* `graph/topics.py` gives a place to look at its topic (permissions, network, ...). Topics order and
  explain places; they must never decide.
* `reviewed_elsewhere.services` in the policy is the only way to SAFE with open parts. Then
  `analysis_complete` and `change_analysis_complete` are both false and the result field
  `reviewed_elsewhere` holds the reason. `server/results.py`, `server/github_publish.py` and
  `web/src/components/ReportView.tsx` each check that reason; change the three together.

* Replay on the website (`server/github_replay.py`, `BR_REPLAY`) uses `GitHubService.inputs`, the same code as a live
  check. It must never take the place of a live check (`jobs.py: LiveSlots`), write to GitHub or use a monthly check.
* Large repositories: a `.tf` file of another folder leaves old gaps alone only when `gitsource.other_code_unused` is
  certain. A folder can be named as `"src"`, `"../v1.0"` or `"lambda-${each.key}"` (`names_a_folder`). The local rule and
  the one in `server/github_api.py` belong together. When unsure, every changed file counts.
* Which changed files count: `parser/file_use.py` (files that the code reads) and `parser/script_files.py` (files that a
  command can use, read word by word). Commands are not parsed completely. An exception that makes a command harmless must be
  tried with real commands first: `ls ..` looked harmless, but the same rule also let `pip install ..` pass.
* The order of actions in a policy counts as no change only when no other block reads that policy (`graph/inherited.py:_read_elsewhere`).
* The App reads many files in groups with GraphQL. After GitHub's limit (`api.rate_limited`) it must ask for nothing more there.

## Installation and GitHub PR delivery

* Build a wheel with `python -m pip wheel . --no-deps --wheel-dir dist`.
  Install it in a fresh venv and use `python -I -m blastradius.cli` to avoid falsely
  testing imports from the source tree. CLI core does not require Streamlit.
* `--github-action` reads a validated pull_request event. Never accept
  pull_request_target, event branch names in shell code, or mismatched base repos.
* `terraform_dir` comes from explicit override or trusted base policy; multiple
  roots must fail clearly. Do not read candidate policy to weaken its own gate.
* `--report-dir` emits all formats from one analysis. CLI exit 0/1/2 is independent
  of comment publication. Action outputs use fixed keys and scalar values only.
* Publication updates only the GitHub Actions bot's marked comment and checks the
  head SHA. Never modify a human's look-alike comment. Tests use a fake API client;
  do not run the publisher against a live PR without explicit authorization.
* GitHub permissions failures leave the report in summary/artifacts. No token is
  embedded in command arguments or logs; use the step-scoped GITHUB_TOKEN env var.
* The source package and hosted PR flow are verified; no PyPI package or Action
  release is published. New releases and new hosted test writes need approval.
* Tests with very large parametrized strings need short explicit IDs: Windows
  environment variables (including PYTEST_CURRENT_TEST) have a 32767-char limit.
* Invoke tests with `python -m pytest`, not the standalone pytest entry point.
  Without an installed project, standalone pytest fails importing blastradius
  from conftest (exit 4); this was reproduced during hosted CI bring-up.
* Published, install-verified analyzer pin: fa3fa2ef37f6c7c71868bc448cba723dc844a496.
  The consumer workflow uses this immutable default; overrides must be full SHAs.
  Move it after engine fixes; `test_every_workflow_copy_pins_the_same_analyzer` lists
  the files. The hosted runs below used an earlier revision.
* GitHub rejects `runner.temp` in job-level defaults.run. Specify it in each
  shell step's working-directory instead. Plain YAML parsing misses this contextual
  validation error; the hosted workflow validator exposed it.
* Linux tests and gate verified in Actions run 35441042287.
* Hosted PR #1 verified BLOCK in run 35441550348 and SAFE after remediation in
  run 35441968970. Bot comment ID 5741664556 was updated, not duplicated. PR stays
  open and unmerged. This proves same-repo public PR delivery, not hosted fork
  permission fallback (which remains mocked locally).
* Acceptance checks must run even when remediation leaves zero diff against base:
  do not use Terraform path filters. Restrict the acceptance job by test-branch
  prefix instead; the copyable consumer workflow also avoids path filters.
