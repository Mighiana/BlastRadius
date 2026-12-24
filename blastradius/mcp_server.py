"""Read-only local Terraform checks over MCP stdio."""

import argparse
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

TIMEOUT_SECONDS = 30
MAX_BYTES = 1_048_576
COVERAGE = (
    " REVIEW REQUIRED is not an approval. SAFE TO MERGE applies only "
    "inside the documented coverage."
)


class _InputError(ValueError):
    """A fixed diagnostic safe to show to the client."""


INVALID_REVISION = "Invalid or unknown Git revision. Check base and head."


def _allowed(path: Path, roots: list[Path]) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError):
        if not any(path.resolve().is_relative_to(root) for root in roots):
            raise _InputError("Path is outside the allowed roots.") from None
        raise
    if not any(resolved.is_relative_to(root) for root in roots):
        raise _InputError("Path is outside the allowed roots.")
    return resolved


def _directory(value: str, roots: list[Path]) -> Path:
    if not value.strip():
        raise _InputError("Missing folder. Supply a directory path.")
    try:
        path = _allowed(Path(value), roots)
    except (FileNotFoundError, NotADirectoryError):
        raise _InputError("Folder does not exist.") from None
    if not path.is_dir():
        raise ValueError("Expected a directory")
    return path


def _file(path: Path, roots: list[Path]) -> Path:
    resolved = _allowed(path, roots)
    if not resolved.is_file():
        raise ValueError("Expected a regular file")
    return resolved


def _directories(roots: list[Path], before: str, after: str, policy: str | None) -> list[str]:
    from blastradius.policy import POLICY_FILENAMES

    baseline = _directory(before, roots)
    candidate = _directory(after, roots)
    for folder in (baseline, candidate):
        for pattern in ("*.tf", "*.tf.json"):
            for source in folder.glob(pattern):
                _file(source, roots)
    args = [f"--before={baseline}", f"--after={candidate}"]
    if policy is not None:
        return [*args, f"--policy={_file(Path(policy), roots)}"]

    # Keep CLI discovery inside the roots even when launched from elsewhere.
    if not any(Path.cwd().is_relative_to(root) for root in roots):
        os.chdir(baseline)
    for folder in (baseline, Path.cwd()):
        for name in POLICY_FILENAMES:
            path = folder / name
            if path.is_symlink() or path.exists():
                return [*args, f"--policy={_file(path, roots)}"]
    return args


def _git(
    roots: list[Path], repo: str, base: str, head: str, terraform_dir: str | None
) -> list[str]:
    folder = _directory(repo, roots)
    # Prevent Git from discovering a parent repository outside the allowed tree.
    metadata = _allowed(folder / ".git", roots)
    if metadata.is_file():
        prefix, _, target = metadata.read_text().strip().partition(": ")
        if prefix != "gitdir":
            raise ValueError("Invalid Git directory")
        metadata = _allowed(folder / target, roots)
    if not metadata.is_dir():
        raise ValueError("Invalid Git directory")
    os.environ["GIT_DIR"] = str(metadata)
    common = metadata / "commondir"
    if common.exists() or common.is_symlink():
        _allowed(metadata / _file(common, roots).read_text().strip(), roots)

    for value in (base, head):
        if not value.strip() or value.lstrip().startswith("-") or "\0" in value:
            raise _InputError(INVALID_REVISION)
    args = [f"--repo={folder}", f"--base={base}", f"--head={head}"]
    if terraform_dir is not None:
        if not terraform_dir.strip() or terraform_dir.lstrip().startswith("-"):
            raise ValueError("Invalid Terraform directory")
        path = Path(terraform_dir.replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts or ":" in terraform_dir:
            raise ValueError("Expected a repository-relative Terraform directory")
        args.append(f"--terraform-dir={terraform_dir}")
    return args


class _CliOutput(StringIO):
    """Capture the typed error while the CLI prints it inside its except block."""

    reason: str | None = None

    def write(self, text: str, /) -> int:
        from blastradius.gitsource import AmbiguousTerraformDir, RefNotFound
        from blastradius.parser.terraform_parser import TerraformSyntaxError
        from blastradius.policy import PolicyError

        error = sys.exception()
        if isinstance(error, RefNotFound):
            self.reason = INVALID_REVISION
        elif isinstance(error, AmbiguousTerraformDir):
            self.reason = "Multiple Terraform folders found. Specify terraform_dir."
        elif isinstance(error, TerraformSyntaxError):
            name = Path(error.filename).name
            self.reason = f"Terraform syntax error in {name!r} near line {error.line}."
        elif isinstance(error, PolicyError):
            self.reason = "Invalid policy. Check the YAML and supported policy settings."
        return super().write(text)


def _worker() -> None:
    """Validate and run the CLI in a disposable process under the call timeout."""
    from blastradius.cli import run

    paths, mode, values = json.load(sys.stdin)
    roots = [Path(path) for path in paths]
    build = _git if mode == "git" else _directories
    output = _CliOutput()
    try:
        args = build(roots, *values)
        status = run([*args, "--format=json"], stream=output)
    except _InputError as error:
        output.reason = str(error)
        status = 2

    # Never forward raw CLI diagnostics, which can include YAML or external paths.
    if status in (0, 1):
        sys.stdout.buffer.write(output.getvalue().encode())
    elif output.reason:
        print(json.dumps(output.reason))
    sys.exit(status)


def _check(roots: list[Path], mode: str, *values: str | None) -> dict[str, Any]:
    from mcp.server.mcpserver.exceptions import ToolError  # type: ignore[import-not-found]

    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        PYTHONPATH=str(Path(__file__).resolve().parents[1]),
        GIT_ALLOW_PROTOCOL="",
        GIT_NO_LAZY_FETCH="1",
        GIT_OPTIONAL_LOCKS="0",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-P",
                "-c",
                "from blastradius.mcp_server import _worker; _worker()",
            ],
            input=json.dumps(([str(root) for root in roots], mode, values)).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        raise ToolError(f"Analysis timed out after {TIMEOUT_SECONDS} seconds") from None
    if len(result.stdout) > MAX_BYTES:
        raise ToolError(f"Analysis exceeds the {MAX_BYTES}-byte answer limit")
    if result.returncode in (0, 1, 2):
        try:
            report = json.loads(result.stdout)
            if result.returncode == 2 and isinstance(report, str):
                raise ToolError(report)
            if result.returncode != 2 and isinstance(report, dict):
                return report
        except ValueError:
            pass
    raise ToolError("Analysis failed. Check allowed roots, Terraform files, policy and revisions.")


def main() -> None:
    try:
        from mcp import types  # type: ignore[import-not-found]
        from mcp.server import MCPServer  # type: ignore[import-not-found]
    except ImportError:
        sys.exit(
            'Install MCP support from the BlastRadius checkout with python -m pip install ".[mcp]"'
        )

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", action="append", type=Path, help="Allowed folder (repeatable)")
    try:
        roots = [root.resolve(strict=True) for root in parser.parse_args().root or [Path.cwd()]]
    except (OSError, RuntimeError):
        parser.error("Cannot resolve --root")
    if not all(root.is_dir() for root in roots):
        parser.error("--root must be a directory")

    server = MCPServer("BlastRadius")
    hints = types.ToolAnnotations(read_only_hint=True, open_world_hint=False)

    @server.tool(
        annotations=hints,
        description="Compare two Terraform folders with optional policy." + COVERAGE,
    )
    def check_directories(before: str, after: str, policy: str | None = None) -> dict[str, Any]:
        return _check(roots, "directories", before, after, policy)

    @server.tool(
        annotations=hints, description="Compare local Git revisions using base policy." + COVERAGE
    )
    def check_git_change(
        repo: str, base: str, head: str, terraform_dir: str | None = None
    ) -> dict[str, Any]:
        return _check(roots, "git", repo, base, head, terraform_dir)

    server.run(transport="stdio")


if __name__ == "__main__":
    main()
