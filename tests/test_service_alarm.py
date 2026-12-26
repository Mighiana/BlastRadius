"""The daily alarm: what it calls a problem, and that it stays a daily, read-only job."""

import contextlib
import re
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


@pytest.mark.parametrize("version", [None, "", "6", "657ba5", MAIN[:8], MAIN, "657BA5C", "657ba5c\n"])
def test_only_the_seven_characters_of_the_commit_are_a_version(version):
    ready = (200, {"status": "ready", **({} if version is None else {"version": version})})
    found, waited, _ = look({f"{SERVICE}/health/ready": [ready]})
    assert found == [f"/health/ready gives no version of seven characters (it gives {version or ''!r})"]
    assert waited == 900


@pytest.mark.parametrize("version", [1234567, 6570000, 1.5, True, ["657ba5c"], {"v": "657ba5c"}])
def test_a_version_that_is_not_text_is_no_version(version):
    found, _, _ = look({f"{SERVICE}/health/ready": [(200, {"status": "ready", "version": version})]})
    assert found == ["/health/ready gives no version of seven characters (it gives '')"]


@pytest.mark.parametrize("later", [
    (200, {"status": "not_ready", "version": MAIN[:7]}),
    (503, {"detail": "not_ready"}),
    (0, None),
])
def test_a_service_that_stops_being_ready_during_the_deploy_is_an_outage(later):
    old = (200, {"status": "ready", "version": "1111111"})
    found, waited, seen = look({f"{SERVICE}/health/ready": [old, later]})
    assert found == [f"/health/ready stopped answering ready and did not come back within 900 s (last status {later[0]})"]
    assert waited == 900 and seen[f"{SERVICE}/api/demo/public_ssh?stage=risky"] == 0


def test_the_right_version_does_not_pass_while_the_service_is_not_ready():
    old = (200, {"status": "ready", "version": "1111111"})
    not_yet = (200, {"status": "not_ready", "version": MAIN[:7]})
    found, waited, _ = look({f"{SERVICE}/health/ready": [old, not_yet, not_yet, READY]})
    assert found == [] and waited == 90


def answers(tmp_path, monkeypatch, reply):
    """What the real `fetch` makes of the bytes a server sends."""
    import socket
    import threading

    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        connection, _ = server.accept()
        with connection:
            connection.recv(65536)
            with contextlib.suppress(OSError):   # the alarm may stop reading before everything is sent
                connection.sendall(reply)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    try:
        return service_alarm.fetch(f"http://127.0.0.1:{server.getsockname()[1]}/health/ready")
    finally:
        thread.join(10)
        server.close()


@pytest.mark.parametrize("reply,expected", [
    pytest.param(b'HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{"status":"ready"}', (200, {"status": "ready"}),
                 id="ready"),
    pytest.param(b'HTTP/1.1 200 OK\r\nContent-Length: 018\r\n\r\n{"status":"ready"}', (200, {"status": "ready"}),
                 id="length-with-a-leading-zero"),
    pytest.param(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\n\r\n{}", (503, None), id="503"),
    pytest.param(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n<html>", (200, None), id="not-json"),
    pytest.param(b"this is not HTTP\r\n\r\n", (0, None), id="not-http"),
    pytest.param(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{", (0, None), id="cut-off"),
    pytest.param(b'HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{"status":"ready"}', (0, None),
                 id="cut-off-but-json"),
    pytest.param(b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n{}", (0, None), id="length-not-a-number"),
    # Short ids: the test name goes into PYTEST_CURRENT_TEST, which Windows limits to 32,767 characters.
    pytest.param(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n" + b"{}" + b" " * (1 << 20), (200, {}),
                 id="rest-not-read"),
    pytest.param(b"HTTP/1.1 200 OK\r\n\r\n[" + b" " * (1 << 20) + b"]", (0, None), id="too-long"),
    pytest.param(b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 200 + b"\r\n{}", (0, None), id="too-many-headers"),
    pytest.param(b"", (0, None), id="closed-without-a-word"),
])
def test_the_real_fetch_never_raises(tmp_path, monkeypatch, reply, expected):
    assert answers(tmp_path, monkeypatch, reply) == expected


def test_the_real_fetch_survives_no_server_and_a_bad_address(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert service_alarm.fetch("http://127.0.0.1:1/health/ready") == (0, None)
    assert service_alarm.fetch("not an address") == (0, None)


def test_the_token_goes_to_github_only(monkeypatch):
    sent = []

    def urlopen(request, timeout):
        sent.append((request.full_url, request.get_header("Authorization")))
        raise OSError

    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.setattr(service_alarm.urllib.request, "urlopen", urlopen)
    service_alarm.fetch("https://api.github.com/repos/o/r/commits/main")
    service_alarm.fetch("https://api.github.com.evil.example/x")
    service_alarm.fetch(f"{SERVICE}/health/ready")
    assert [header for _, header in sent] == ["Bearer t", None, None]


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
    assert uses and all(re.fullmatch("[0-9a-f]{40}", use.split("@")[1]) for use in uses)
    # ready 3 min + deploy 15 min must fit into the job's limit
    assert 20 <= job["timeout-minutes"] <= 30
