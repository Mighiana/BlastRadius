# Replay merged Terraform changes

See what the check would have said about the changes that your team merged already, before you install anything. Run it from a source checkout with the Python dependencies available. There, use `python -m blastradius.cli replay` in place of `blastradius replay`.

```sh
blastradius replay --repo .
blastradius replay --repo . --ref main --last 100 --terraform-dir "prod west"
blastradius replay --repo . --jobs 2 --format markdown > replay.md
blastradius replay --repo . --policy reviewed.yml --format json > replay.json
```

Replay reads local Git objects and uses temporary snapshots. It leaves your branch, index and working files alone. The selected ref defaults to HEAD. A shallow clone limits the available history.

## On the website, for a connected repository

Open **GitHub** in your workspace, choose the project and press **Check them now** under “Check your last merged changes”. It works on a phone.

* It looks at up to 15 pull requests that were merged last into the default branch and checks the first five that changed Terraform of the project, with the project's rules of today. The page says how many others it left out. They are found among the 100 closed pull requests that were updated last.
* It compares what the merge changed on the branch: also after a squash, and after a rebase of up to 30 commits whose messages stayed the same. Another rebase is shown as not checked and does not take the place of one of the five.
* It does not count for the monthly limit, writes nothing to GitHub and gives way to the checks of open pull requests. A workspace can start it once an hour.
* The result stays for about an hour, in the memory of the server only. An update of the service removes it earlier. The limits for size are those of a normal check.

For more changes, use the workflow or the command line. The operator can switch this off with `BR_REPLAY=false`.

## In GitHub, without installing anything

Copy [github-replay.yml](github-replay.yml) to `.github/workflows/blastradius-replay.yml` on the default branch. Open **Actions**, **BlastRadius replay**, **Run workflow**. It checks the default branch. The report is on the page of the run, and as a file under **Artifacts** for seven days. The workflow starts only by hand, reads the repository and writes nothing to it. For a newer version, copy the file again.

In a public repository everybody can read that report, and it can name risks that are still there. Use the command line there.

## Which changes count?

Replay walks the first parents of the selected ref, newest first. It takes the last 50 commits that changed a `.tf` or `.tfvars` file. Set `--last` from 1 to 500. Each merge or squash counts once, compared with its first parent. A commit without a parent is skipped.

Within that window, replay looks for folders containing Terraform files before or after each commit. A nested `.tfvars` file belongs to its nearest enclosing Terraform folder. Replay follows local module calls back to the roots that use them, including indirect calls. Use `--terraform-dir` to keep only changes concerning one repository-relative root. Otherwise it checks up to five roots in path order and reports how many it skipped.

Each root uses the Git check and the policy from the parent commit. An explicit `--policy` file overrides that policy for every comparison. The strictest decision wins. A module call in a file that cannot be read is not followed. Missing baselines, unreadable roots, folders that hold only values and skipped roots count toward changes that could not be checked in full. A partially checked change can still have a block or review. Replay uses one worker by default and accepts up to four with `--jobs`.

## Reading the report

A block means the rules would have stopped the change. The team may have intended it. On a branch other than your main one, changes that are not merged count too: use `--ref main`.

The report shows blocks first, then new risks, then the other changes with the places to look at. The other changes are sorted by what they are about, permissions first, and a line counts the [topics](coverage.md#the-places-to-look-at). It names the first ones; the JSON report has them all.

For a block or a new risk, replay compares the same parent and root with the selected ref. It matches stable finding and critical path IDs. **Still there** means a match exists. **No longer there** means a complete comparison found no match. A folder that was removed counts as empty. For something that was removed or replaced, the text report says **not found at the selected ref** when it is not found there, and nothing otherwise. **Not known** covers unreadable inputs, absence under incomplete coverage and blocks without a trackable ID. A block with several findings is still there if any of its blocked roots has a match. This comparison cannot tell whether someone fixed and later reintroduced the same finding.

JSON contains `schema_version` 1, the resolved `ref`, a `shallow` flag, a `summary` and ordered `changes`. Each change includes its commit and base SHAs, date, subject, changed files, decision, roots and omitted root count. Look for `error` on a change or root and `status` on tracked findings. Progress goes to stderr.

Exit 0 means replay ran, including when changes would have been blocked. Exit 2 means invalid input or no change to check.
