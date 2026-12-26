"""What the GitHub comment says when a change could not be checked, and what to do about it.

Every text answers two questions of the person who opened the pull request: what went wrong, and
what helps. File names come from the pull request, so they are shown as untrusted text.
"""

from __future__ import annotations

import posixpath

from blastradius.brand import NAME
from blastradius.server.failures import FailureCode, failure_code, failure_location
from blastradius.server.github_comment import _code

MOVED = "github_terraform_moved"
NOT_CHECKED = "This change was not checked, so somebody should look at it."
_ACTION = "The [GitHub Action]({url}/guide#actions) accepts larger folders and can also read a saved plan."
_SMALLER = f"Choose a smaller folder in the [project settings]({{url}}/settings). {_ACTION}"
_AGAIN = f"Push a new commit to try again. If it happens again: {_SMALLER[0].lower()}{_SMALLER[1:]}"
_SAVED_PLAN = "check a saved plan with the [GitHub Action]({url}/guide#actions)"
_NO_ACCESS = (
    f"{NAME} can no longer read this repository. On GitHub, check that the App is installed, not suspended, "
    "and that this repository is selected. Then push a new commit."
)
_INTERRUPTED = "The service restarted during this check. Push a new commit to start a new one."
_NO_ANSWER = "GitHub did not answer as expected. Push a new commit in a few minutes to try again."

FAILURE_DETAILS: dict[str, str] = {
    "analysis_quota_exceeded": (
        "This workspace has used all checks of its plan for this month. New checks are possible again on the first "
        "day of next month (UTC). See [Usage and plans]({url}/billing)."
    ),
    "github_no_terraform": (
        "This change has no `.tf` file in {root}. If your Terraform files are in another folder, change "
        "“Terraform root” in the [project settings]({url}/settings), then push a new commit."
    ),
    MOVED: (
        "The target branch has no `.tf` file in {root}, and this change also changes or removes Terraform files in "
        "another place, so parts may have moved. A comparison with an empty folder could then miss what gets weaker. "
        f"Add the new folder in a pull request of its own, or {_SAVED_PLAN}."
    ),
    "github_unsupported_terraform": (
        "In {root}, or in a local module it calls, there is a `.tf.json` file, a `.tf` file with an unusual name, or "
        f"one that is stored with Git LFS. {NAME} cannot read these from GitHub. Change that file, or {_SAVED_PLAN}."
    ),
    "github_blob_invalid": "A `.tf` file of this project is not plain UTF-8 text. Save it as UTF-8 and push again.",
    "github_unsupported_tree": (
        f"{{root}}, or something in it that ends in `.tf`, is a symbolic link or a Git submodule, which {NAME} does not follow. Use normal files there, or "
        f"{_SAVED_PLAN}."
    ),
    "github_unsafe_tree": (
        f"A file or folder name in this repository has a form that {NAME} does not accept, for example a backslash. "
        "Rename it and push again."
    ),
    "github_source_limit": f"There are too many files in {{root}}, or they are too large, for a check from GitHub. {_SMALLER}",
    "github_response_limit": f"This repository has a file or a list of files that is too large to read from GitHub. {_ACTION}",
    "github_tree_incomplete": (
        "GitHub did not give the complete list of files, which happens in very large repositories. "
        f"Push a new commit to try again. {_ACTION}"
    ),
    "github_budget_exceeded": f"Reading the files from GitHub took too long or needed too many requests. {_AGAIN}",
    FailureCode.ANALYSIS_TIMEOUT: f"The check took longer than the time limit. {_AGAIN}",
    FailureCode.RESOURCE_LIMIT_EXCEEDED: f"The check needed more than the resources it may use. {_AGAIN}",
    FailureCode.RESULT_TOO_LARGE: f"The result is too large to keep. {_SMALLER}",
    "github_installation_unavailable": _NO_ACCESS,
    "github_access_denied": _NO_ACCESS,
    "github_token_invalid": _NO_ACCESS,
    "github_unavailable": _NO_ANSWER,
    "github_rate_limited": "GitHub limits how many requests it answers, and that limit is reached. Push a new commit in an hour to try again.",
    "github_response_invalid": _NO_ANSWER,
    FailureCode.SERVER_RESTARTED: _INTERRUPTED,
    "service_stopping": _INTERRUPTED,
    FailureCode.INVALID_ANALYSIS_INPUT: (
        "The Terraform files in {root} could not be analyzed. Run `terraform validate` there and correct what it "
        f"reports. If it reports nothing, {_SAVED_PLAN}."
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


def failure_details(error: str | None, root: str, public_url: str) -> str:
    """The reason and the next step. `error` can also name the broken file and its line."""
    folder = "the top folder of the repository" if posixpath.normpath(root) == "." else f"the folder {_code(root)}"
    text = _broken_file(error, root) or FAILURE_DETAILS.get(failure_code(error) or "", OTHER).format(
        root=folder, url=public_url.rstrip("/")
    )
    return f"{NOT_CHECKED}\n\n{text}"
