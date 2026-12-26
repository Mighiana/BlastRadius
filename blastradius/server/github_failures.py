"""What the GitHub comment says when a change could not be checked, and what to do about it.

Every text answers two questions of the person who opened the pull request: what went wrong, and
what helps. File names come from the pull request, so they are shown as untrusted text.
"""

from __future__ import annotations

import posixpath

from blastradius.brand import NAME
from blastradius.server.failures import FailureCode, failure_location
from blastradius.server.github_comment import _code

NOT_CHECKED = "This change was not checked, so somebody should look at it."
_ACTION = "The [GitHub Action]({url}/guide#actions) accepts larger folders and can also read a saved plan."
_TOO_LARGE = (
    "There are too many or too large files in {root} for a check from GitHub. Choose a smaller folder in the "
    f"[project settings]({{url}}/settings). {_ACTION}"
)
_NO_ACCESS = (
    f"{NAME} can no longer read this repository. On GitHub, check that the App is installed, not suspended, "
    "and that this repository is selected. Then push a new commit."
)
_NOT_A_PLAIN_FILE = (
    f"There is a symbolic link, a submodule or a Git LFS file in {{root}}, which {NAME} "
    "does not follow. Use a normal file there, or check a saved plan with the [GitHub Action]({url}/guide#actions)."
)
_INTERRUPTED = "The service restarted during this check. Push a new commit to start a new one."
_NO_ANSWER = "GitHub did not answer as expected. Push a new commit in a few minutes to try again."

FAILURE_DETAILS: dict[str, str] = {
    "analysis_quota_exceeded": (
        "This workspace has used all checks of its plan for this month. New checks are possible again on the first "
        "day of next month (UTC). See [Usage and plans]({url}/billing)."
    ),
    "github_no_terraform": (
        "There is no `.tf` file in {root}. If your Terraform files are in another folder, change "
        "“Terraform root” in the [project settings]({url}/settings), then push a new commit."
    ),
    "github_unsupported_terraform": (
        f"There is a `.tf.json` file or a file that is not plain Terraform text in {{root}}, which {NAME} cannot "
        "read. Check a saved plan with the [GitHub Action]({url}/guide#actions) instead."
    ),
    "github_unsafe_tree": _NOT_A_PLAIN_FILE,
    "github_unsupported_tree": _NOT_A_PLAIN_FILE,
    "github_source_limit": _TOO_LARGE,
    "github_response_limit": _TOO_LARGE,
    "github_budget_exceeded": _TOO_LARGE,
    "github_tree_incomplete": _TOO_LARGE,
    FailureCode.RESOURCE_LIMIT_EXCEEDED: _TOO_LARGE,
    FailureCode.RESULT_TOO_LARGE: _TOO_LARGE,
    FailureCode.ANALYSIS_TIMEOUT: _TOO_LARGE,
    "github_installation_unavailable": _NO_ACCESS,
    "github_access_denied": _NO_ACCESS,
    "github_token_invalid": _NO_ACCESS,
    "github_unavailable": _NO_ANSWER,
    "github_rate_limited": _NO_ANSWER,
    "github_response_invalid": _NO_ANSWER,
    FailureCode.SERVER_RESTARTED: _INTERRUPTED,
    "service_stopping": _INTERRUPTED,
    FailureCode.INVALID_ANALYSIS_INPUT: (
        "The Terraform files in {root} could not be read. Run `terraform validate` there, correct what it reports "
        "and push again."
    ),
}
OTHER = (
    "The check could not be finished. Push a new commit to try again. If it happens twice, check a saved plan with "
    "the [GitHub Action]({url}/guide#actions)."
)
_PROBLEM = {
    "open": "line {line}: this block has no opening `{{`",
    "end": "line {line}: the file ends too early, a closing `}}` or a quote is missing",
}


def _broken_file(error: str | None, root: str) -> str | None:
    place = failure_location(error)
    if place is None:
        return None
    problem = _PROBLEM.get(place["reason"], "near line {line}: look for a missing bracket, quote or value")
    where = f"{_code(posixpath.normpath(posixpath.join(root, place['file'])))}, {problem.format(line=place['line'])}"
    if place["snapshot"] == "baseline":
        return (
            f"The target branch has a syntax error in {where}. It was there before this pull request. "
            "Correct it on the target branch, or merge a correction first."
        )
    return f"This change has a syntax error in {where}. Correct it and push again."


def failure_details(run_error: str | None, job_error: str | None, root: str, public_url: str) -> str:
    """The reason and the next step. `job_error` can also name the broken file and its line."""
    broken = _broken_file(job_error, root)
    folder = "the top folder of the repository" if posixpath.normpath(root) == "." else f"the folder {_code(root)}"
    text = broken or FAILURE_DETAILS.get(run_error or "", OTHER).format(
        root=folder, url=public_url.rstrip("/")
    )
    return f"{NOT_CHECKED}\n\n{text}"
