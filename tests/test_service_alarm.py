"""The daily alarm: what it calls a problem, and that it stays a daily, read-only job."""

import sys
from datetime import date
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import service_alarm  # noqa: E402

SERVICE = "https://service.example"
MAIN = "657ba5c5c87977ecef395da69b856332a41a193c"
READY = (200, {"status": "ready", "version": MAIN[:7]})
GOOD = {
    f"{SERVICE}/health/ready": [READY],
    "https://api.github.com/repos/o/r/commits/main": [(200, {"sha": MAIN})],
    f"{SERVICE}/api/demo/public_ssh?stage=risky": [(200, {"decision": "BLOCK CHANGE"})],
    f"{SERVICE}/api/demo/public_ssh?stage=safe": [(200, {"decision": "SAFE TO MERGE"})],
}


def look(changed=None, ends=date(2027, 1, 22), today=date(2026, 12, 26)):
    """Problems found; each page gives its answers in turn and repeats the last one."""
    pages = {**GOOD, **(changed or {})}
    seen = dict.fromkeys(pages, 0)
    now = [0.0]

    def get(url):
        answers = pages[url]
        seen[url] += 1
        return answers[min(seen[url], len(answers)) - 1]

    def sleep(seconds):
        now[0] += seconds

    found = service_alarm.problems(SERVICE, "o/r", ends, today=today, get=get, sleep=sleep, clock=lambda: now[0])
    return found, now[0], seen


def test_a_healthy_service_has_no_problem_and_is_asked_once():
    found, waited, seen = look()
    assert found == [] and waited == 0
    assert set(seen.values()) == {1}


def test_a_sleeping_service_gets_three_minutes():
    asleep = (0, None)
    found, waited, _ = look({f"{SERVICE}/health/ready": [asleep] * 17 + [READY]})
    assert found == [] and waited == 170
    found, waited, seen = look({f"{SERVICE}/health/ready": [(503, {"detail": "not_ready"})]})
    assert found == ["/health/ready did not answer ready within 180 s (last status 503)"]
    assert waited == 180
    assert seen[f"{SERVICE}/api/demo/public_ssh?stage=risky"] == 0


def test_a_page_that_is_not_the_service_is_not_ready():
    found, _, _ = look({f"{SERVICE}/health/ready": [(200, None)]})
    assert found and "/health/ready" in found[0]


def test_a_running_deploy_gets_patience_and_an_old_version_is_a_problem():
    old = (200, {"status": "ready", "version": "1111111"})
    found, waited, _ = look({f"{SERVICE}/health/ready": [old, old, (503, None), READY]})
    assert found == [] and waited == 90
    found, waited, _ = look({f"{SERVICE}/health/ready": [old]})
    assert found == [f"the service runs version 1111111, the newest commit on main is {MAIN[:7]}"]
    assert waited == 900


@pytest.mark.parametrize("ready", [(200, {"status": "ready"}), (200, {"status": "ready", "version": ""})])
def test_a_service_without_a_version_is_a_problem(ready):
    found, _, _ = look({f"{SERVICE}/health/ready": [ready]})
    assert found == [f"the service runs version {ready[1].get('version')}, the newest commit on main is {MAIN[:7]}"]


def test_main_moves_while_the_deploy_runs():
    newer = "2222222" + "0" * 33
    found, _, _ = look({
        f"{SERVICE}/health/ready": [READY, (200, {"status": "ready", "version": "2222222"})],
        "https://api.github.com/repos/o/r/commits/main": [(200, {"sha": newer})],
    })
    assert found == []


def test_github_not_answering_is_a_problem_of_its_own():
    found, _, _ = look({"https://api.github.com/repos/o/r/commits/main": [(403, None)]})
    assert found == ["the newest commit on main could not be read (status 403)"]


@pytest.mark.parametrize("answer", [(200, {"decision": "SAFE TO MERGE"}), (503, {"detail": "demos_warming"}), (200, None)])
def test_a_wrong_demo_is_a_problem(answer):
    found, _, _ = look({f"{SERVICE}/api/demo/public_ssh?stage=risky": [answer]})
    assert len(found) == 1 and found[0].startswith("demo public_ssh (risky) answered")


@pytest.mark.parametrize("today,problem", [
    (date(2027, 1, 7), False),   # 15 days
    (date(2027, 1, 8), True),    # 14 days
    (date(2027, 1, 22), True),
    (date(2027, 2, 1), True),
])
def test_the_database_must_end_more_than_14_days_from_today(today, problem):
    found, _, _ = look(today=today)
    assert bool(found) is problem
    assert all("database ends on 2027-01-22" in line for line in found)


def test_every_problem_is_reported_together(capsys, monkeypatch):
    found, _, _ = look({f"{SERVICE}/api/demo/public_ssh?stage=safe": [(200, {"decision": "BLOCK CHANGE"})]},
                       today=date(2027, 1, 20))
    assert len(found) == 2
    monkeypatch.setattr(service_alarm, "problems", lambda *a, **k: ["one", "two"])
    arguments = ["--service", SERVICE, "--repository", "o/r", "--database-ends", "2027-01-22"]
    assert service_alarm.main(arguments) == 1
    assert capsys.readouterr().out == "PROBLEM: one\nPROBLEM: two\n"
    monkeypatch.setattr(service_alarm, "problems", lambda *a, **k: [])
    assert service_alarm.main(arguments) == 0
    with pytest.raises(SystemExit):
        service_alarm.main([*arguments[:-1], "22.01.2027"])


def test_the_workflow_is_daily_read_only_and_has_no_secret():
    text = (ROOT / ".github/workflows/service-alarm.yml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    on = data.get("on", data.get(True))
    assert set(on) == {"schedule", "workflow_dispatch"}
    (schedule,) = on["schedule"]
    minute, hour, *rest = schedule["cron"].split()
    assert minute.isdigit() and hour.isdigit() and rest == ["*", "*", "*"]   # once a day, never a keep-alive
    assert data["permissions"] == {"contents": "read"}
    assert "secrets." not in text and "pull_request" not in text
    assert all("permissions" not in job for job in data["jobs"].values())
    assert date.fromisoformat(data["env"]["DATABASE_ENDS"])
    assert text.count("2027-01-22") == 1
    (job,) = data["jobs"].values()
    uses = [step["uses"] for step in job["steps"] if "uses" in step]
    assert all(len(use.split("@")[1]) == 40 for use in uses)
    # ready 3 min + deploy 15 min must fit into the job's limit
    assert job["timeout-minutes"] >= 20
