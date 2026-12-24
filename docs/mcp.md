# Local Terraform checks over MCP

A coding assistant can check a change before you open a pull request. Both
read-only tools return the [CLI](cli.md) JSON report.

- `check_directories(before, after, policy=None)` compares two Terraform
  folders. Supply a trusted policy file or let the CLI look in the baseline
  folder and then the server's working folder if it is allowed.
- `check_git_change(repo, base, head, terraform_dir=None)` compares two local
  revisions. Use the repository root. Policy comes from the base revision.
  For multiple Terraform roots, specify a repository-relative folder such as
  `infra` unless the base policy selects one. Uncommitted changes are ignored.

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

### Codex

Add this section to `~/.codex/config.toml`.

```toml
[mcp_servers.blastradius]
command = "/opt/venv/bin/blastradius-mcp"
args = ["--root", "/work/project"]
```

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
