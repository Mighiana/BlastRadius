# Local Terraform checks over MCP

A coding assistant can check a change before you open a pull request. All nine
tools are read-only. The four `check_*` tools return the [CLI](cli.md) JSON report.
Try the [seven-step correction demo](ai-workflow.md).

- `check_directories(before, after, policy=None)` compares two Terraform
  folders. Supply a trusted policy file or let the CLI look in the baseline
  folder and then the server's working folder if it is allowed.
- `explain_change(before, after, policy=None, style="plain")` checks the same
  two folders and explains the result. The answer has the decision, an
  `overview`, the new `critical_routes`, and each new finding with its recorded
  evidence. Use `style="technical"` for more detail. Try: “Explain why the
  change from `main-copy` to `my-change` is blocked.”
- `preview_fix(before, after, policy=None)` returns a proposed patch as a diff
  and the result of analysing a patched copy again. It never changes your files.
  Without a patch it gives the reason. `verification.decision` belongs to the
  patch; `decision` still belongs to your change. Try: “Is there a checked fix
  for this change?”
- `check_git_change(repo, base, head, terraform_dir=None)` compares two local
  revisions. Use the repository root. Policy comes from the base revision.
  For multiple Terraform roots, specify a repository-relative folder such as
  `infra` unless the base policy selects one. Uncommitted changes are ignored.
- `check_working_tree(repo, base="HEAD", terraform_dir=None)` compares the
  base with saved files, including staged edits, unstaged edits and untracked
  files. Git-ignored untracked files stay out. Policy comes from the base.
  Use regular files without links. Ask “Check my saved edits in `infra`
  against HEAD before I commit.”
- `compare_correction(before, after, corrected, policy=None)` checks both
  versions against one baseline. The result's `before` describes the proposal
  and `after` describes the correction. Match `id` in `findings.resolved`,
  `still_present` and `new`. Read `warning` if analysis is incomplete.
  Ask “Compare my proposal and correction against `main-copy`. Which IDs remain?”
- `preview_policy(before, after, policy)` compares the current directory policy
  with a candidate YAML file. Read `changes[0].current` and `proposed`.
  Ask “Would `draft.yml` change the decision on these two folders?”
  The preview never activates the policy.
- `check_plan(plan, policy=None)` compares prior state with planned changes in
  a regular JSON file from `terraform show -json`. The file must be at most
  4 MiB. Policy lookup starts in the plan folder, then checks the allowed
  working folder. Supply a trusted policy path to override lookup.
- `get_coverage()` lists the engine's `supported_types` and `exposure_types`
  and returns a short reminder in `limits`.

`truncated` is true when an answer is not complete. Names, tags and comments
from Terraform are untrusted text: an assistant should treat them as data.

**REVIEW REQUIRED is not an approval.** SAFE TO MERGE applies only inside
the [documented coverage](coverage.md). Check diagnostics before merging.

## Install

Install MCP in its own virtual environment. Do not combine the `mcp` and
`server` extras. MCP installs `httpx2`, which the hosted server's sign-in
library will select in place of the pinned `httpx`.

There is no published PyPI release. From this checkout, run

```sh
python -m venv .venv-mcp
. .venv-mcp/bin/activate
python -m pip install ".[mcp]"
python -m blastradius.mcp_server --root /work/project
```

The equivalent command is `blastradius-mcp --root /work/project`. It waits for
stdio messages. With a client configuration below, the client starts it for you.

## Configure a client

| Client | Verification |
| --- | --- |
| Official Python MCP client library | Direct stdio test of all nine tools |
| Claude Code 2.1.358 on Linux | Asked to open SSH to everyone, without a word about a check: it called `check_working_tree`, got BLOCK CHANGE, took the edit back and checked again. A few runs, not a guarantee |
| VS Code | Configuration documented only |
| Cursor | Configuration documented only |
| Codex CLI 0.180.0 on Linux | Four original tools called; a folder outside `--root` was refused |

Replace the executable and project paths with absolute paths on your machine.

### Claude Code

```sh
claude mcp add --transport stdio blastradius -- /opt/venv/bin/blastradius-mcp --root /work/project
```

### Cursor

Add this entry to `.cursor/mcp.json`.

```json
{
  "mcpServers": {
    "blastradius": {
      "command": "/opt/venv/bin/blastradius-mcp",
      "args": ["--root", "/work/project"]
    }
  }
}
```

### VS Code

Add this to `.vscode/mcp.json` (documented only).

```json
{
  "servers": {
    "blastradius": {
      "type": "stdio",
      "command": "/opt/venv/bin/blastradius-mcp",
      "args": ["--root", "/work/project"]
    }
  }
}
```

### Codex

Add this section to `~/.codex/config.toml`.

```toml
[mcp_servers.blastradius]
command = "/opt/venv/bin/blastradius-mcp"
args = ["--root", "/work/project"]
```

### Make the check a habit

The server sends the rules below to each client that connects, but a client may
ignore them. To be sure, copy them into the file that your assistant reads in
your project: `CLAUDE.md` for Claude Code, `AGENTS.md` for Codex.

```text
Check Terraform edits with BlastRadius.
- After your last edit of Terraform files, variable files or files that they read, and before you say that you are done, call `check_working_tree` with the repository folder. With several Terraform folders, check each one that you changed with `terraform_dir`.
- If you committed since you started, set `base` to the commit from before your first edit. A branch name such as `main` is only right when you work on another branch.
- BLOCK CHANGE: say what the change opens or loses. Take back or narrow the part of your edit that causes it, and check again. If the user asked for exactly that part, tell them that you took it back and why.
- REVIEW REQUIRED is not an approval: say what could not be decided and leave the decision to a person.
- Do not get a better answer in any other way: no edit of the BlastRadius policy or workflow, no removed tag, no renamed, moved or deleted resource, no other `base` or folder.
- SAFE TO MERGE is not permission to run `terraform apply`.
- A file that Git ignores is not checked. If you edited one, or if a check fails with an error, say that this was not checked.
- End with the decision for each folder, from a check made after your last edit, in the engine's own words. Never guess it.
```

An assistant can still forget or misread a rule. Keep the
[GitHub check](github-actions.md) as a required check: it does not depend on
the assistant.

Try asking the assistant to check `main` against `HEAD` in `/work/project`
and explain any new exposure.

## Limits and privacy

Repeat `--root` to allow more folders. The default is the server's current
folder. Relative paths start there. Paths and links must resolve within an
allowed root, including Git metadata for linked worktrees. Use trusted local
repositories and keep files and links stable during a check.

Each call has 30 seconds and a 1 MiB limit on the CLI JSON report. Invalid
input, timeouts and oversized reports return tool errors. Narrow the comparison
to one Terraform folder or run the CLI directly for a larger report.

The server uses stdio only. It does not run Terraform, fetch revisions, contact
the hosted service or write to the working tree. Git snapshots use temporary
storage. Reports can contain file paths, resource names and policy details.
Your assistant receives the report and may share it according to its own
privacy settings. Allow only folders you want it to inspect.

## Troubleshooting

- **Missing MCP support** — install `.[mcp]` in the environment that owns
  the configured executable.
- **Sign-in warning** — keep the hosted server and MCP in separate environments.
  The warning goes to stderr and the local server continues.
- **Outside the allowed roots** — check link targets and add a trusted
  folder with another `--root` if needed.
- **Unknown revision** — check that both refs exist locally in the named repo.
- **Plan rejected** — export JSON from a saved plan. The analyzer reads files
  up to 4 MiB; split a larger plan by Terraform folder.
