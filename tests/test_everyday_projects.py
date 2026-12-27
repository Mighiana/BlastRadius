"""Twenty small projects with five edits each, and the answer that a careful reader would give.

Codex wrote the projects, the edits and the `expected` answers without looking at the checker. Where the
checker gives another answer, `answer` holds it and `KNOWN` says why. An edit that stops matching, or that
starts to match, has to be looked at.
"""

import json

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.security.decision import decide
from tests.conftest import ROOT

PROJECTS = json.loads((ROOT / "tests/data/everyday_projects.json").read_text(encoding="utf-8"))
KNOWN = {
    "p04-5": "a second AWS service may use a role: AWS services count as the owner's own",
    "p05-5": "a wider range inside the private network is not judged",
    "p20-4": "a wider range inside the private network is not judged",
    "p19-2": "the new value comes from a .tfvars file, and the command line decides which file applies",
    "p08-2": "a policy with `each.value` could choose by tag",
    "p08-4": "another resource is made for each changed queue",
    "p12-2": "a policy that is not read could choose by tag",
    "p12-4": "a policy that is not read changed",
    "p13-1": "the tags of a backup plan are not on the list of harmless settings",
    "p19-3": "a policy with a condition changed",
}
ORDER = ["SAFE", "REVIEW", "BLOCK"]
CASES = [(f"{name}-{number}", project["files"], edit)
         for name, project in PROJECTS.items() for number, edit in enumerate(project["edits"], 1)]


def result(folder, files):
    for path, text in files.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text(text, encoding="utf-8")
    return analyze(build_graph(parse_directory(folder)))


@pytest.mark.parametrize("name,files,edit", CASES, ids=[case[0] for case in CASES])
def test_the_answer(tmp_path, name, files, edit):
    after = dict(files)
    for path, change in edit["change"].items():
        if change is None:
            del after[path]
        else:
            start, end, text = change
            lines = files.get(path, "").splitlines(keepends=True)
            after[path] = "".join(lines[:start]) + text + "".join(lines[end:])
    assert after != files
    answer = decide(compare(result(tmp_path / "a", files), result(tmp_path / "b", after))).decision.value.split()[0]
    assert answer == edit.get("answer", edit["expected"]), edit["what"]


def test_every_other_answer_has_a_reason():
    assert {name for name, _, edit in CASES if "answer" in edit} == set(KNOWN)
    milder = {name for name, _, edit in CASES if ORDER.index(edit.get("answer", edit["expected"])) < ORDER.index(edit["expected"])}
    assert milder == {"p04-5", "p05-5", "p20-4", "p19-2"}
    assert len(CASES) == 100
