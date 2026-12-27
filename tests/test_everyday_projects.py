"""Three sets of twenty small projects with five edits each, and the answer that a careful reader would give.

Codex wrote the projects, the edits and the `expected` answers without looking at the checker. Where the
checker gives another answer, `answer` holds it and `KNOWN` says why. An edit that stops matching, or that
starts to match, has to be looked at.

The checker was improved with all three, so none says how often it is right about other projects. Before
that, the first set had 74 of 100 expected answers, the second one 83 and the third one 74. No dangerous edit
was called safe in the second and the third.
"""

import json

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.security.decision import decide
from tests.conftest import ROOT

PROJECTS = {
    mark + name: project for mark, file in (("", "everyday_projects.json"), ("b-", "everyday_projects_2.json"), ("c-", "everyday_projects_3.json"))
    for name, project in json.loads((ROOT / "tests/data" / file).read_text(encoding="utf-8")).items()}
KNOWN = {
    "p04-5": "a second AWS service may use a role: AWS services count as the owner's own",
    "p05-5": "a wider range inside the private network is not judged",
    "p20-4": "a wider range inside the private network is not judged",
    "p08-2": "a policy with `each.value` could choose by tag",
    "p12-2": "a policy that is not read could choose by tag",
    "p13-1": "the tags of a backup plan are not on the list of harmless settings",
    "p19-3": "a policy with a condition changed",
    "b-p17-2": "which rules exist comes from a .tfvars file, and the command line can choose another value",
    "b-p20-4": "only buckets have sensitive data in the model; the report names the queue that anyone can read",
    "b-p09-5": "a schedule can have a time zone, where a day can skip the new hour",
    "c-p10-1": "an alarm on the old name of a metric would stop working",
    "c-p10-5": "a number that comes out of a `for_each` map is not followed",
    "c-p11-1": "another name replaces a backup plan",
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
    assert milder == {"p04-5", "p05-5", "p20-4", "b-p20-4"}
    assert len(CASES) == 300
